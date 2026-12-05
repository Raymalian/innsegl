// SPDX-License-Identifier: Apache-2.0

package chaos

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"innsegl.dev/innsegl/internal/commitpath"
	"innsegl.dev/innsegl/internal/event"
	"innsegl.dev/innsegl/internal/gateway"
	"innsegl.dev/innsegl/internal/ledger"
	"innsegl.dev/innsegl/internal/spire"
)

const k9GatewayToolID = "toolu_ops003_replay"

// This covers the handoff between a relayed tool call and its result when a
// core process dies. The session, registration, tool observation and event
// write go through the gateway that the campaign will drive.
func TestOPS003GatewayReplaysObservedResultAfterCoreRestart(t *testing.T) {
	c := newK9Campaign(t)
	g := newK9Gateway(t, c)
	g.start(t, c)
	g.post(t, "/_gateway/session-workspace", http.StatusNoContent, map[string]string{
		"session_id": g.session, "cwd": filepath.Join(c.repos, filepath.FromSlash(k9Repo)),
		"repo": k9Repo, "branch": "main", "task": "ops-003",
	})

	first := k9GatewayInvocation(k9GatewayToolID)
	if reply := g.post(t, "/v1/messages", http.StatusOK, first); !strings.Contains(reply, k9GatewayToolID) {
		t.Fatalf("model response did not contain the observed tool call: %s", reply)
	}
	mappings, err := gateway.OpenPostgresMappingStore(t.Context(), c.stack.dsn())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mappings.Close)
	before, found, err := mappings.BySessionAgent(t.Context(), g.session, "main")
	if err != nil || !found {
		t.Fatalf("reading registration before the kill: found=%t, error=%v", found, err)
	}
	ref := spire.RunRef{AgentType: "main", TaskID: "ops-003", RunID: before.RunID}
	if _, exists, lookupErr := c.admin.LookupRun(t.Context(), ref); lookupErr != nil || !exists {
		t.Fatalf("registration was not active in SPIRE: found=%t, error=%v", exists, lookupErr)
	}

	if calls := k9GatewayEvents(c.chainState(t), before.RunID, event.EventTypeToolCall); len(calls) != 0 {
		t.Fatalf("the tool result was already recorded before the kill: %+v", calls)
	}

	c.daemon.kill(t)
	// Model another fixture claiming the released port before the core restarts.
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", strings.TrimPrefix(g.url, "https://"))
	if err != nil {
		t.Fatalf("occupying the previous gateway address: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	other := httptest.NewUnstartedServer(http.NotFoundHandler())
	if closeErr := other.Listener.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	other.Listener = listener
	other.StartTLS()
	t.Cleanup(other.Close)
	g.start(t, c)
	result := json.RawMessage(`{"stream":true,"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"` + k9GatewayToolID + `","content":"observed success"}]}]}`)
	// Keep the model response from reaching the caller while the recorder
	// finishes asynchronously. A successful HTTP response cannot establish
	// this crash boundary.
	g.holdResult.Store(true)
	interrupted := make(chan error, 1)
	go func() {
		_, _, requestErr := g.request(t.Context(), g.session, "/v1/messages", "", result)
		interrupted <- requestErr
	}()
	var original event.Fields
	var originalReply []byte
	var recordKey string
	if !k9WaitFor(15*time.Second, func() bool {
		calls := k9GatewayEvents(c.chainState(t), before.RunID, event.EventTypeToolCall)
		if len(calls) != 1 {
			return false
		}
		key, keyOK := calls[0][event.FieldIdempotencyKey].(string)
		if !keyOK || key == "" {
			t.Fatalf("tool call has no recorder claim key: %v", calls[0])
		}
		reply, replyFound, lookupErr := c.idem.Lookup(t.Context(), key)
		if lookupErr != nil {
			t.Fatalf("reading recorder reply: %v", lookupErr)
		}
		if !replyFound || reply.CompletedAt.IsZero() || len(reply.Response) == 0 {
			return false
		}
		original, originalReply, recordKey = calls[0], reply.Response, key
		return true
	}) {
		t.Fatalf("the restarted core did not complete the recording for %s:\n%s", before.RunID, c.daemon.stderr.String())
	}
	c.daemon.kill(t)
	if interruptedErr := <-interrupted; interruptedErr == nil {
		t.Fatal("the caller received a response while the model was held")
	}
	g.holdResult.Store(false)
	g.start(t, c)
	g.post(t, "/v1/messages", http.StatusOK, result)
	replayReply, found, lookupErr := c.idem.Lookup(t.Context(), recordKey)
	if lookupErr != nil || !found || !bytes.Equal(replayReply.Response, originalReply) {
		t.Fatalf("replay did not preserve the original recorder reply: found=%t, error=%v", found, lookupErr)
	}
	state := c.chainState(t)
	after, found, err := mappings.BySessionAgent(t.Context(), g.session, "main")
	if err != nil || !found || after.RunID != before.RunID {
		t.Fatalf("replayed results did not retain run %s: mapping=%+v, found=%t, error=%v", before.RunID, after, found, err)
	}
	if count := len(k9GatewayEvents(state, before.RunID, event.EventTypeRunRegistered)); count != 1 {
		t.Fatalf("replay left %d registration events, want 1", count)
	}
	calls := k9GatewayEvents(state, before.RunID, event.EventTypeToolCall)
	if len(calls) != 1 || calls[0][event.FieldToolName] != "Bash" || !reflect.DeepEqual(calls[0], original) {
		t.Fatalf("replay did not record exactly the original tool call: %+v", calls)
	}
	digest, ok := calls[0][event.FieldPayloadDigest].(string)
	if !ok || !strings.HasPrefix(digest, event.HashPrefix) {
		t.Fatalf("tool call did not carry a body digest: %v", calls[0])
	}
	bodyPath := filepath.Join(c.workDir, "tool-calls", before.RunID, strings.TrimPrefix(digest, event.HashPrefix)+".json")
	body, err := os.ReadFile(bodyPath)
	if err != nil {
		t.Fatal(err)
	}
	var evidence struct {
		ToolUseID      string `json:"tool_use_id"`
		ResultObserved bool   `json:"result_observed"`
		Result         string `json:"result"`
	}
	if err := json.Unmarshal(body, &evidence); err != nil {
		t.Fatal(err)
	}
	if event.Digest(body) != digest || evidence.ToolUseID != k9GatewayToolID || !evidence.ResultObserved || evidence.Result != "observed success" {
		t.Fatalf("replayed tool result does not match the ledger or original call: %+v", evidence)
	}

	if _, err := ledger.Verify(state.records); err != nil {
		t.Fatalf("the replayed chain does not verify: %v", err)
	}
	t.Logf("saved gateway observation and replayed result on original run %s after SIGKILL", before.RunID)
}

func k9GatewayEvents(state k9State, runID, kind string) []event.Fields {
	var events []event.Fields
	for _, row := range state.records {
		if row[event.FieldRunID] == runID && row[event.FieldEventType] == kind {
			events = append(events, row)
		}
	}
	return events
}

type k9Gateway struct {
	ca      string
	session string
	env     []string

	holdResult atomic.Bool

	mu     sync.RWMutex // workers keep making requests across core restarts
	url    string
	client *http.Client
}

func newK9Gateway(t *testing.T, c *k9Campaign) *k9Gateway {
	t.Helper()
	g := &k9Gateway{session: uuid.NewString()}
	model := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct{ Content json.RawMessage }
		}
		if r.URL.Path != "/v1/messages" || json.NewDecoder(r.Body).Decode(&body) != nil || len(body.Messages) != 1 {
			http.Error(w, "invalid fixture request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		var toolIDs string
		if err := json.Unmarshal(body.Messages[0].Content, &toolIDs); err == nil {
			for index, id := range strings.Fields(toolIDs) {
				if !commitpath.IsToolUseID(id) {
					t.Errorf("invalid fixture tool ID %s", id)
					return
				}
				if _, writeErr := fmt.Fprintf(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":%d,\"content_block\":{\"type\":\"tool_use\",\"id\":%q,\"name\":\"Bash\",\"input\":{\"command\":\":\"}}}\n\nevent: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":%d}\n\n", index, id, index); writeErr != nil {
					t.Logf("sending fixture tool call: %v", writeErr)
					return
				}
			}
		} else if g.holdResult.Load() {
			<-r.Context().Done()
			return
		}
		if _, err := io.WriteString(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"); err != nil {
			t.Logf("ending fixture response: %v", err)
		}
	}))
	t.Cleanup(model.Close)
	modelCA := filepath.Join(c.workDir, "model-ca.pem")
	if err := os.WriteFile(modelCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: model.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	public := filepath.Join(c.workDir, "gateway-certs")
	g.ca = filepath.Join(public, gateway.CACertFileName)
	g.env = []string{
		"INNSEGL_LEDGER_DSN=" + c.stack.dsn(),
		"INNSEGL_GATEWAY_LISTEN=127.0.0.1:0",
		"INNSEGL_GATEWAY_UPSTREAM=" + model.URL,
		"INNSEGL_GATEWAY_CA_KEY_DIR=" + filepath.Join(c.workDir, "gateway-key"),
		"INNSEGL_GATEWAY_CA_CERT_DIR=" + public,
		"INNSEGL_CORE_LOG_DIR=" + filepath.Join(c.workDir, "tool-calls"),
		"SSL_CERT_FILE=" + modelCA,
		gateway.EnvSessionEndGrace + "=10ms",
	}
	return g
}

func (g *k9Gateway) start(t *testing.T, c *k9Campaign) {
	t.Helper()
	addr := c.startCore(t, g.env)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.client == nil {
		g.client = commitpath.TrustedHTTPClient(func(name string) string {
			if name == commitpath.EnvExtraCACerts {
				return g.ca
			}
			return ""
		})
		t.Cleanup(g.client.CloseIdleConnections)
	} else {
		g.client.CloseIdleConnections()
	}
	g.url = "https://" + addr
}

func (g *k9Gateway) post(t *testing.T, route string, status int, payload any) string {
	t.Helper()
	code, out, err := g.request(t.Context(), g.session, route, "", payload)
	if err != nil || code != status {
		t.Fatalf("gateway %s returned %d, want %d: %s (%v)", route, code, status, out, err)
	}
	return out
}

func (g *k9Gateway) request(ctx context.Context, session, route, statement string, payload any) (int, string, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, "", err
	}
	g.mu.RLock()
	url, client := g.url, g.client
	g.mu.RUnlock()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url+route, bytes.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Claude-Code-Session-Id", session)
	if statement != "" {
		req.Header.Set(gateway.StatementHeader, statement)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out), err
}

func k9GatewayInvocation(toolIDs string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"stream":true,"messages":[{"role":"user","content":%q}]}`, toolIDs))
}
