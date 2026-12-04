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
	"slices"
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

// ENG-007 covers both ends of retirement: a durable signal before any ledger
// write, and a second signal after the original retirement is complete.
func TestENG007GatewayReplaysDurableSessionEndAfterSIGKILL(t *testing.T) {
	c := requireCrashCampaign(t)
	session := uuid.NewString()
	upstream, modelCA, _ := startGatewayCrashModel(t)
	core, client := c.startCrashGateway(t, c.stack.socatAddr, upstream, modelCA, session)
	client.stateWorkspace(t)
	client.requirePost(t, "/v1/messages", http.StatusOK, gatewayCrashMessage())

	records := c.chain(t)
	if len(records) != 1 || records[0][event.FieldEventType] != event.EventTypeRunRegistered {
		t.Fatalf("expected one registration before retirement: %v", records)
	}
	registered := records[0]
	_, runID, _ := gatewayRegistrationFields(t, registered)
	ref := spire.RunRef{AgentType: crashGatewayAgent, TaskID: crashGatewayTask, RunID: runID}
	c.cleanupGatewayRegistrationEntry(t, ref)

	ends := gateway.NewPostgresSessionEndStore(c.pool)
	waitForMark := func(wantOpen bool) {
		t.Helper()
		if !c.waitForState(t, func(ctx context.Context) (bool, error) {
			open, err := ends.Open(ctx, time.Now().Add(-gateway.SessionEndReload))
			found := slices.ContainsFunc(open, func(mark gateway.SessionEndEvent) bool { return mark.SessionID == session })
			return found == wantOpen, err
		}) {
			t.Fatalf("session-end mark did not reach open=%t", wantOpen)
		}
	}
	end := map[string]string{"session_id": session}
	client.requirePost(t, "/_gateway/session-end", http.StatusNoContent, end)
	waitForMark(true)
	if count := countEvents(c.chain(t), event.EventTypeRunRetired, runID); count != 0 || !c.hasEntry(t, ref) {
		t.Fatalf("expected a persisted signal before retirement: retired events=%d, run=%s", count, runID)
	}
	core.kill(t)
	c.countKill()

	// Restart without sending another end signal. The restored mark must retire
	// the original run and be cleared only after that retirement succeeds.
	core, client = c.startCrashGateway(t, c.stack.socatAddr, upstream, modelCA, session)
	waitForMark(false)
	records = c.chain(t)
	retiredIndex := slices.IndexFunc(records, func(row event.Fields) bool {
		return row[event.FieldEventType] == event.EventTypeRunRetired && row[event.FieldRunID] == runID
	})
	if retiredIndex < 0 || c.hasEntry(t, ref) {
		t.Fatalf("restored mark did not retire %s and remove its SPIRE entry: %v", runID, records)
	}
	retired := records[retiredIndex]

	// A repeated end signal may itself survive a crash. Its replay must leave
	// the original ledger event and timestamp intact and clear the new mark.
	client.requirePost(t, "/_gateway/session-end", http.StatusNoContent, end)
	waitForMark(true)
	core.kill(t)
	c.countKill()
	c.startCrashGateway(t, c.stack.socatAddr, upstream, modelCA, session)
	waitForMark(false)
	if c.hasEntry(t, ref) {
		t.Fatalf("replaying retirement recreated the SPIRE entry for %s", runID)
	}
	c.assertOriginalLifecycleEvent(t, registered)
	c.assertOriginalLifecycleEvent(t, retired)
	c.verifyChain(t)
}

// ENG-007 also covers a kill after SPIRE has created the entry, while the
// registration reply is still waiting to become durable in PostgreSQL.
func TestENG007GatewayReplaysRegistrationWithEntryAndPendingReply(t *testing.T) {
	c := requireCrashCampaign(t)
	session := uuid.NewString()
	upstream, modelCA, _ := startGatewayCrashModel(t)
	proxy := c.stallingProxyToSPIRE(t)
	core, gatewayHTTP := c.startCrashGateway(t, proxy.addr(), upstream, modelCA, session)
	gatewayHTTP.stateWorkspace(t)
	proxy.arm()
	interrupted := make(chan error, 1)
	go func() {
		interrupted <- gatewayHTTP.post(t.Context(), "/v1/messages", http.StatusOK, gatewayCrashMessage())
	}()

	registered := c.awaitGatewayCrashEvent(t, event.EventTypeRunRegistered, "", proxy)
	key, runID, _ := gatewayRegistrationFields(t, registered)
	parked, release := c.parkedOnTheReply(t, key)
	defer release()
	if alreadyDone, err := parked(t.Context()); err != nil || alreadyDone {
		t.Fatalf("lock the registration reply while SPIRE is parked: already done=%t, error=%v", alreadyDone, err)
	}
	proxy.resume()
	if !c.waitForState(t, parked) {
		t.Fatal("registration did not block on completing its reply")
	}

	ref := spire.RunRef{AgentType: crashGatewayAgent, TaskID: crashGatewayTask, RunID: runID}
	c.cleanupGatewayRegistrationEntry(t, ref)
	pending, found := c.idemRecord(t, key)
	if !found || pending.Status != crashInProgress || len(pending.Response) != 0 || !c.hasEntry(t, ref) {
		t.Fatalf("expected a SPIRE entry and a pending reply before SIGKILL: found=%t, reply=%+v", found, pending)
	}
	core.kill(t)
	c.countKill()
	proxy.close()
	if err := <-interrupted; err == nil {
		t.Fatal("registration succeeded before the interrupted reply was recorded")
	}
	release()

	_, replay := c.startCrashGateway(t, c.stack.socatAddr, upstream, modelCA, session)
	replay.stateWorkspace(t)
	c.assertGatewayRegistrationReplay(t, replay, registered, nil)
}

// Once the registration is durable, the gateway may still die before the
// caller gets an answer. Replaying must keep the original reply bytes.
func TestENG007GatewayReplaysRegistrationWithRecordedReply(t *testing.T) {
	c := requireCrashCampaign(t)
	session := uuid.NewString()
	arrived := make(chan struct{})
	releaseModel := make(chan struct{})
	defer close(releaseModel)
	upstream, modelCA, _ := startGatewayCrashModelWithGate(t, func(ctx context.Context) {
		close(arrived)
		select {
		case <-ctx.Done():
		case <-releaseModel:
		}
	})
	core, client := c.startCrashGateway(t, c.stack.socatAddr, upstream, modelCA, session)
	client.stateWorkspace(t)
	interrupted := make(chan error, 1)
	go func() {
		interrupted <- client.post(t.Context(), "/v1/messages", http.StatusOK, gatewayCrashMessage())
	}()
	select {
	case <-arrived:
	case <-time.After(crashTriggerBudget):
		t.Fatal("the gateway did not reach the held model response")
	}

	records := c.chain(t)
	if len(records) != 1 || records[0][event.FieldEventType] != event.EventTypeRunRegistered {
		t.Fatalf("expected one registration before the model reply: %v", records)
	}
	registered := records[0]
	key, runID, _ := gatewayRegistrationFields(t, registered)
	c.cleanupGatewayRegistrationEntry(t, spire.RunRef{AgentType: crashGatewayAgent, TaskID: crashGatewayTask, RunID: runID})
	before, found := c.idemRecord(t, key)
	if !found || before.Status != crashCompleted || len(before.Response) == 0 {
		t.Fatalf("expected a recorded registration reply before SIGKILL: found=%t, reply=%+v", found, before)
	}
	core.kill(t)
	c.countKill()
	if err := <-interrupted; err == nil {
		t.Fatal("the caller received a reply despite the held model response")
	}

	_, replay := c.startCrashGateway(t, c.stack.socatAddr, upstream, modelCA, session)
	replay.stateWorkspace(t)
	c.assertGatewayRegistrationReplay(t, replay, registered, before.Response)
}

func (c *campaign) cleanupGatewayRegistrationEntry(t *testing.T, ref spire.RunRef) {
	t.Helper()
	t.Cleanup(func() {
		// These cases use separate ledgers but share the test SPIRE stack.
		// Release the exact entry so later reconciliation sees only its own run.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := c.admin.RetireRun(ctx, ref); err != nil {
			t.Errorf("clean up the SPIRE entry for %s: %v", ref.RunID, err)
		}
	})
}

func gatewayRegistrationFields(t *testing.T, registered event.Fields) (key, runID, spiffeID string) {
	t.Helper()
	key, keyOK := registered[event.FieldIdempotencyKey].(string)
	runID, runOK := registered[event.FieldRunID].(string)
	spiffeID, identityOK := registered[event.FieldSpiffeID].(string)
	if !keyOK || !runOK || !identityOK || key == "" || runID == "" || spiffeID == "" {
		t.Fatalf("registration event lacks the replay key or identity: %v", registered)
	}
	return key, runID, spiffeID
}

func (c *campaign) assertGatewayRegistrationReplay(t *testing.T, replay gatewayCrashHTTP, registered event.Fields, originalReply []byte) {
	t.Helper()
	key, runID, spiffeID := gatewayRegistrationFields(t, registered)
	replay.requirePost(t, "/v1/messages", http.StatusOK, gatewayCrashMessage())
	completed, found := c.idemRecord(t, key)
	if !found || completed.Status != crashCompleted {
		t.Fatalf("replay did not complete the original registration: found=%t, reply=%+v", found, completed)
	}
	if originalReply != nil && !bytes.Equal(completed.Response, originalReply) {
		t.Fatal("replay changed the reply recorded before SIGKILL")
	}
	var reply registerReply
	decodeInto(t, json.RawMessage(completed.Response), &reply)
	if reply.RunID != runID || reply.SPIFFEID != spiffeID || reply.ExpiresAt == "" {
		t.Fatalf("replay changed the registration identity: %+v, want %s / %s", reply, runID, spiffeID)
	}
	replay.requirePost(t, "/v1/messages", http.StatusOK, gatewayCrashMessage())
	again, found := c.idemRecord(t, key)
	if !found || !bytes.Equal(again.Response, completed.Response) {
		t.Fatal("a second request changed the recorded registration reply")
	}
	mappings, err := gateway.OpenPostgresMappingStore(t.Context(), c.dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer mappings.Close()
	mapping, found, err := mappings.BySessionAgent(t.Context(), replay.sessionID, crashGatewayAgent)
	if err != nil || !found || mapping.RunID != runID {
		t.Fatalf("session replay did not map to the original run: mapping=%+v, found=%t, error=%v", mapping, found, err)
	}
	c.assertOriginalLifecycleEvent(t, registered)
	c.live(spiffeID)
	c.entryCensus(t)
	c.reconcileEntries(t, crashEntryScope{EntrySource: c.admin, baseline: c.entriesAtStart})
}

// Each case has its own ledger. Reconcile the real SPIRE entries added since
// its start, and leave the shared stack's pre-existing entries to their ledgers.
type crashEntryScope struct {
	spire.EntrySource
	baseline []string
}

func (s crashEntryScope) ListAgentEntries(ctx context.Context) ([]spire.Entry, error) {
	entries, err := s.EntrySource.ListAgentEntries(ctx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(entries, func(entry spire.Entry) bool {
		return slices.Contains(s.baseline, entry.SPIFFEID)
	}), nil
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
	return startGatewayCrashModelWithGate(t, nil)
}

func startGatewayCrashModelWithGate(t *testing.T, holdFirstReply func(context.Context)) (url, root string, hits *atomic.Int64) {
	t.Helper()
	hits = &atomic.Int64{}
	model := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/messages" {
			http.NotFound(w, r)
			return
		}
		if hits.Add(1) == 1 && holdFirstReply != nil {
			holdFirstReply(r.Context())
			return
		}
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
