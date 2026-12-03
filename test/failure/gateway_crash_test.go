// SPDX-License-Identifier: Apache-2.0

//go:build destructive

package failure

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"

	"innsegl.dev/innsegl/internal/commitpath"
	"innsegl.dev/innsegl/internal/event"
	"innsegl.dev/innsegl/internal/gateway"
	"innsegl.dev/innsegl/internal/spire"
)

const (
	crashGatewayTask  = "gateway-crash-replay"
	crashGatewayAgent = "main"
)

// ENG-007 interrupts the actual core process at both ledger-before-SPIRE
// boundaries. The model reply is scripted. Registration, retirement, replay,
// SPIRE and the ledger are the deployment's real paths.
func TestENG007GatewayReplaysRegistrationAndRetirementAfterSIGKILL(t *testing.T) {
	c := requireCrashCampaign(t)
	session := uuid.NewString()
	upstream, modelCA, _ := startGatewayCrashModel(t)

	registerSPIRE := c.stallingProxyToSPIRE(t)
	first, firstHTTP := c.startCrashGateway(t, registerSPIRE.addr(), upstream, modelCA, session)
	firstHTTP.stateWorkspace(t)
	registerSPIRE.arm()
	interrupted := make(chan error, 1)
	go func() {
		interrupted <- firstHTTP.post(t.Context(), "/v1/messages", http.StatusOK, gatewayCrashMessage())
	}()
	registered := c.awaitGatewayCrashEvent(t, event.EventTypeRunRegistered, "", registerSPIRE)
	runID := fmt.Sprint(registered[event.FieldRunID])
	ref := spire.RunRef{AgentType: crashGatewayAgent, TaskID: crashGatewayTask, RunID: runID}
	if c.hasEntry(t, ref) {
		t.Fatal("SPIRE already holds the entry while registration is parked")
	}
	first.kill(t)
	c.countKill()
	registerSPIRE.close()
	if err := <-interrupted; err == nil {
		t.Fatal("registration returned success before the interrupt")
	}
	t.Logf("ENG-007 killed the core after run_registered and before the SPIRE entry for %s", runID)

	retireSPIRE := c.stallingProxyToSPIRE(t)
	second, secondHTTP := c.startCrashGateway(t, retireSPIRE.addr(), upstream, modelCA, session)
	secondHTTP.stateWorkspace(t)
	for range 2 {
		secondHTTP.requirePost(t, "/v1/messages", http.StatusOK, gatewayCrashMessage())
	}
	mappings, err := gateway.OpenPostgresMappingStore(t.Context(), c.dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mappings.Close)
	mapping, found, err := mappings.BySessionAgent(t.Context(), session, crashGatewayAgent)
	if err != nil || !found || mapping.RunID != runID || !c.hasEntry(t, ref) {
		t.Fatalf("registration replay did not restore the original run and SPIRE entry: mapping=%+v, found=%t, error=%v", mapping, found, err)
	}
	c.assertOriginalLifecycleEvent(t, registered)

	retireSPIRE.arm()
	secondHTTP.requirePost(t, "/_gateway/session-end", http.StatusNoContent, map[string]string{"session_id": session})
	retired := c.awaitGatewayCrashEvent(t, event.EventTypeRunRetired, runID, retireSPIRE)
	if !c.hasEntry(t, ref) {
		t.Fatal("SPIRE entry already disappeared while retirement is parked")
	}
	second.kill(t)
	c.countKill()
	retireSPIRE.close()
	t.Logf("ENG-007 killed the core after run_retired and before deleting the SPIRE entry for %s", runID)

	c.startCrashGateway(t, c.stack.socatAddr, upstream, modelCA, session)
	if !c.waitForState(t, func(ctx context.Context) (bool, error) {
		_, found, err := c.admin.LookupRun(ctx, ref)
		return !found, err
	}) {
		t.Fatal("the restarted gateway did not replay the persisted session end and delete the SPIRE entry")
	}
	c.assertOriginalLifecycleEvent(t, registered)
	c.assertOriginalLifecycleEvent(t, retired)
	c.verifyChain(t)
}

// OPS-178 sends SIGTERM while Gateway registration is parked inside SPIRE.
// The process must let that request finish and commit its reply before exit.
func TestOPS178GatewayDrainsAnInFlightRegistrationOnSIGTERM(t *testing.T) {
	c := requireCrashCampaign(t)
	session := uuid.NewString()
	upstream, modelCA, _ := startGatewayCrashModel(t)
	proxy := c.stallingProxyToSPIRE(t)
	d, gatewayHTTP := c.startCrashGateway(t, proxy.addr(), upstream, modelCA, session)
	gatewayHTTP.stateWorkspace(t)
	proxy.arm()
	finished := make(chan error, 1)
	go func() {
		finished <- gatewayHTTP.post(t.Context(), "/v1/messages", http.StatusOK, gatewayCrashMessage())
	}()
	registered := c.awaitGatewayCrashEvent(t, event.EventTypeRunRegistered, "", proxy)
	key, ok := registered[event.FieldIdempotencyKey].(string)
	if !ok || key == "" {
		t.Fatal("registration did not carry its claim key")
	}
	before, found := c.idemRecord(t, key)
	if !found || before.Status != crashInProgress {
		t.Fatalf("expected an in-flight registration claim, got %s (present=%t)", before.Status, found)
	}

	started := time.Now()
	if err := d.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM: %v", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- d.cmd.Wait() }()
	select {
	case err := <-exited:
		d.dead = true
		t.Fatalf("core exited before the gateway could drain the request: %v", err)
	case <-time.After(100 * time.Millisecond):
		proxy.resume()
	}
	select {
	case err := <-exited:
		d.dead = true
		if err != nil {
			t.Fatalf("core did not exit cleanly on SIGTERM: %v", err)
		}
	case <-time.After(5 * time.Second):
		// Wait already owns the child here. Kill and reap through its channel.
		if err := d.cmd.Process.Kill(); err != nil {
			t.Logf("cleaning up the core after the SIGTERM deadline: %v", err)
		}
		<-exited
		d.dead = true
		t.Fatalf("core did not stop within five seconds of SIGTERM: %s", d.stderr.String())
	}
	if err := <-finished; err != nil {
		t.Fatalf("gateway cut off the in-flight registration: %v", err)
	}
	after, found := c.idemRecord(t, key)
	if !found || after.Status != crashCompleted {
		t.Errorf("shutdown left the registration claim in %q (present=%t)", after.Status, found)
	}
	c.assertOriginalLifecycleEvent(t, registered)
	c.verifyChain(t)
	t.Logf("OPS-178 drained the in-flight gateway registration and exited in %s", time.Since(started).Round(time.Millisecond))
}

// Observe the real gateway during a partition of its SPIRE link. The same
// session must resume without a provisional run or a duplicate ledger event.
func TestGatewayRegistrationFailsClosedDuringSPIREPartition(t *testing.T) {
	c := requireCrashCampaign(t)
	session := uuid.NewString()
	upstream, modelCA, hits := startGatewayCrashModel(t)
	proxy := c.stallingProxyToSPIRE(t)
	d, client := c.startCrashGateway(t, proxy.addr(), upstream, modelCA, session)
	client.stateWorkspace(t)
	proxy.close()
	client.requirePost(t, "/v1/messages", http.StatusServiceUnavailable, gatewayCrashMessage())
	if count := hits.Load(); count != 0 {
		t.Fatalf("the disconnected core forwarded %d model requests without a SPIRE entry", count)
	}
	mappings, err := gateway.OpenPostgresMappingStore(t.Context(), c.dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mappings.Close)
	if mapping, found, err := mappings.BySessionAgent(t.Context(), session, crashGatewayAgent); found || err != nil {
		t.Fatalf("failed registration published a session mapping or the mapping store failed: %+v, found=%t, error=%v", mapping, found, err)
	}
	records := c.chain(t)
	if len(records) != 1 || records[0][event.FieldEventType] != event.EventTypeRunRegistered {
		t.Fatalf("the failed attempt did not stop at one durable registration event: %v", records)
	}
	runID := fmt.Sprint(records[0][event.FieldRunID])
	ref := spire.RunRef{AgentType: crashGatewayAgent, TaskID: crashGatewayTask, RunID: runID}
	if c.hasEntry(t, ref) {
		t.Fatal("the partitioned core created a SPIRE entry")
	}
	d.reap()

	_, recovered := c.startCrashGateway(t, c.stack.socatAddr, upstream, modelCA, session)
	recovered.stateWorkspace(t)
	recovered.requirePost(t, "/v1/messages", http.StatusOK, gatewayCrashMessage())
	if count := hits.Load(); count != 1 || !c.hasEntry(t, ref) {
		t.Fatalf("replay did not restore the original SPIRE entry and forward once: model requests=%d", count)
	}
	c.assertOriginalLifecycleEvent(t, records[0])
	c.verifyChain(t)
}

func startGatewayCrashModel(t *testing.T) (url, root string, hits *atomic.Int64) {
	t.Helper()
	hits = &atomic.Int64{}
	model := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/messages" {
			http.NotFound(w, r)
			return
		}
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, `{"type":"message","content":[]}`); err != nil {
			t.Logf("writing the scripted model reply: %v", err)
		}
	}))
	t.Cleanup(model.Close)
	modelCA := filepath.Join(t.TempDir(), "model-ca.pem")
	if err := os.WriteFile(modelCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: model.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}

	return model.URL, modelCA, hits
}

func (c *campaign) awaitGatewayCrashEvent(t *testing.T, kind, runID string, proxy *stallingProxy) event.Fields {
	t.Helper()
	// Retirement is triggered by the real gateway's 30-second sweep.
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		if proxy.withheld() != 0 {
			for _, row := range c.chain(t) {
				if row[event.FieldEventType] == kind && (runID == "" || row[event.FieldRunID] == runID) {
					return row
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("core did not reach the SPIRE call after %s; bytes held=%d", kind, proxy.withheld())
	return nil
}

func (c *campaign) assertOriginalLifecycleEvent(t *testing.T, original event.Fields) {
	t.Helper()
	kind := original[event.FieldEventType]
	count := 0
	for _, row := range c.chain(t) {
		if row[event.FieldEventType] != kind {
			continue
		}
		count++
		if !reflect.DeepEqual(row, original) {
			t.Errorf("replay changed the original %s event: got %v, want %v", kind, row, original)
		}
	}
	if count != 1 {
		t.Errorf("replay left %d %s events in the fresh ledger, want one", count, kind)
	}
}

type gatewayCrashHTTP struct {
	url       string
	client    *http.Client
	sessionID string
}

func (c *campaign) startCrashGateway(t *testing.T, spireAddr, upstream, root, sessionID string, extra ...string) (*daemon, gatewayCrashHTTP) {
	t.Helper()
	caDir := t.TempDir()
	args := append(c.coreArgs(spireAddr), "-also", "gateway", "-writer-lease-ttl", "2s")
	d := c.launchWithEnv(t, []string{
		"INNSEGL_LEDGER_DSN=" + c.dsn,
		"INNSEGL_GATEWAY_LISTEN=127.0.0.1:0",
		"INNSEGL_GATEWAY_UPSTREAM=" + upstream,
		"INNSEGL_GATEWAY_CA_KEY_DIR=" + filepath.Join(caDir, "key"),
		"INNSEGL_GATEWAY_CA_CERT_DIR=" + caDir,
		"SSL_CERT_FILE=" + root,
		gateway.EnvSessionEndGrace + "=10ms",
	}, append(args, extra...)...)
	var addr string
	if !c.waitForState(t, func(context.Context) (bool, error) {
		lines := strings.Fields(d.stdout.String())
		if len(lines) < 2 {
			return false, nil
		}
		addr = lines[1]
		return true, nil
	}) {
		t.Fatalf("gateway did not publish its address: %s", d.stderr.String())
	}
	client := commitpath.TrustedHTTPClient(func(name string) string {
		if name == commitpath.EnvExtraCACerts {
			return filepath.Join(caDir, gateway.CACertFileName)
		}
		return ""
	})
	t.Cleanup(client.CloseIdleConnections)
	return d, gatewayCrashHTTP{url: "https://" + addr, client: client, sessionID: sessionID}
}

func (h gatewayCrashHTTP) stateWorkspace(t *testing.T) {
	t.Helper()
	h.requirePost(t, "/_gateway/session-workspace", http.StatusNoContent, map[string]string{
		"session_id": h.sessionID, "cwd": "/workspace", "repo": "github.com/org/scratch",
		"branch": crashGatewayTask, "task": crashGatewayTask,
	})
}

func gatewayCrashMessage() json.RawMessage {
	return json.RawMessage(`{"messages":[{"role":"user","content":"Exercise crash replay"}]}`)
}

func (h gatewayCrashHTTP) requirePost(t *testing.T, route string, want int, payload any) {
	t.Helper()
	if err := h.post(t.Context(), route, want, payload); err != nil {
		t.Fatal(err)
	}
}

func (h gatewayCrashHTTP) post(ctx context.Context, route string, want int, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url+route, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Claude-Code-Session-Id", h.sessionID)
	resp, err := h.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	reply, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != want {
		return fmt.Errorf("gateway %s returned %d, want %d: %s", route, resp.StatusCode, want, reply)
	}
	if want == http.StatusServiceUnavailable && resp.Header.Get("Retry-After") == "" {
		return fmt.Errorf("gateway %s did not supply Retry-After during the outage: %s", route, reply)
	}
	return nil
}
