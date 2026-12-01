// SPDX-License-Identifier: Apache-2.0

//go:build destructive

package failure

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"innsegl.dev/innsegl/internal/event"
	"innsegl.dev/innsegl/internal/gateway"
	"innsegl.dev/innsegl/internal/mcp"
	"innsegl.dev/innsegl/internal/spire"
)

var healthAddrPattern = regexp.MustCompile(`\bhealth=([^\s]+)`)

// healthAddr waits for the server to report where its health endpoints are.
func healthAddr(t *testing.T, d *daemon) string {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if m := healthAddrPattern.FindStringSubmatch(d.stderr.String()); m != nil {
			return m[1]
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("`innsegl serve` never reported its health address. stderr:\n%s", d.stderr.String())
	return ""
}

// getJSON reads one health endpoint.
func getJSON(t *testing.T, url string, into any) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("build a request for %s: %v", url, err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("read %s: %v", url, err)
	}
	if into != nil {
		if err := json.Unmarshal(body, into); err != nil {
			t.Fatalf("%s returned %q, which is not the documented JSON: %v", url, body, err)
		}
	}
	return res.StatusCode
}

// livenessWire and readinessWire are the documented health shapes, declared
// here rather than imported: internal/mcp keeps its wire structs unexported,
// and a test that read the report through the same struct that wrote it would
// not be reading the wire at all.
type livenessWire struct {
	Alive      bool   `json:"alive"`
	Version    string `json:"version"`
	ObservedAt string `json:"observed_at"`
	// Dependencies must NOT appear: liveness contacts nothing.
	Dependencies []json.RawMessage `json:"dependencies"`
}

type readinessWire struct {
	Ready        bool   `json:"ready"`
	Version      string `json:"version"`
	ObservedAt   string `json:"observed_at"`
	Dependencies []struct {
		Dependency string `json:"dependency"`
		Reachable  bool   `json:"reachable"`
		Class      string `json:"error_class"`
		Retryable  bool   `json:"retryable"`
		Detail     string `json:"detail"`
		LatencyMS  int64  `json:"latency_ms"`
		CheckedAt  string `json:"checked_at"`
	} `json:"dependencies"`
}

func countRegistrations(records []event.Fields) int {
	n := 0
	for _, rec := range records {
		if kind, ok := rec[event.FieldEventType].(string); ok && kind == event.EventTypeRunRegistered {
			n++
		}
	}
	return n
}

// TestTheServedRegisterAgentIsMetered checks that the shipped gateway's
// registration wiring applies ADR-0025 before writing state or forwarding.
func TestTheServedRegisterAgentIsMetered(t *testing.T) {
	c := requireCrashCampaign(t)
	t.Cleanup(func() {
		for _, record := range c.chain(t) {
			if record[event.FieldEventType] != event.EventTypeRunRegistered {
				continue
			}
			ref := spire.RunRef{AgentType: crashGatewayAgent, TaskID: crashGatewayTask, RunID: fmt.Sprint(record[event.FieldRunID])}
			if _, err := c.admin.RetireRun(context.Background(), ref); err != nil {
				t.Errorf("removing fixture SPIRE entry %s: %v", ref.RunID, err)
			}
		}
	})
	upstream, modelCA, hits := startGatewayCrashModel(t)
	metered, first := c.startCrashGateway(t, c.stack.socatAddr, upstream, modelCA, uuid.NewString(),
		"-register-rate-calls", "1", "-register-rate-window", "1h")
	first.stateWorkspace(t)
	first.requirePost(t, "/v1/messages", http.StatusOK, gatewayCrashMessage())
	if got := countRegistrations(c.chain(t)); got != 1 {
		t.Fatalf("the admitted request left %d registration events, want one", got)
	}

	// Distinct session, same agent and task. The request needs a new
	// registration and shares the first request's rate-limit bucket.
	second := first
	second.sessionID = uuid.NewString()
	second.stateWorkspace(t)
	second.requirePost(t, "/v1/messages", http.StatusServiceUnavailable, gatewayCrashMessage())
	if got := countRegistrations(c.chain(t)); got != 1 {
		t.Fatalf("the refused request changed the number of registration events to %d", got)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("the gateway forwarded %d requests with one registration admitted", got)
	}

	metered.reap()
	_, control := c.startCrashGateway(t, c.stack.socatAddr, upstream, modelCA, uuid.NewString(),
		"-register-rate-calls", "0")
	for range 2 {
		control.sessionID = uuid.NewString()
		control.stateWorkspace(t)
		control.requirePost(t, "/v1/messages", http.StatusOK, gatewayCrashMessage())
	}
	if got := countRegistrations(c.chain(t)); got != 3 {
		t.Fatalf("the unmetered control left %d total registrations, want three", got)
	}
	if got := hits.Load(); got != 3 {
		t.Fatalf("the unmetered control left %d total forwarded requests, want three", got)
	}
}

// TestTheHealthEndpointsThroughTheShippedServer is IP §6.6 and ADR-0024 as the
// operator meets them.
//
// The stack this file runs against has a real SPIRE and a real Postgres and no
// Sigstore at all — RM-030 builds that — and the server is pointed at a closed
// port for Fulcio and Rekor. That is exactly the shape MCP-012 asks for: one
// dependency down, the other two up. `ready` must be false, the report must
// NAME the one that is down, and it must not go uniformly red.
func TestTheHealthEndpointsThroughTheShippedServer(t *testing.T) {
	c := requireCrashCampaign(t)
	d := c.launch(t, c.coreArgs(c.stack.socatAddr)...)
	base := "http://" + healthAddr(t, d)

	// --- /healthz contacts nothing ---------------------------------------
	//
	// Sigstore is unreachable for this process. If liveness were derived from
	// a dependency, this would be the request that showed it: an orchestrator
	// would restart every replica over somebody else's outage.
	var live livenessWire
	if code := getJSON(t, base+mcp.LivePath, &live); code != http.StatusOK {
		t.Fatalf("GET %s = %d with a dependency down, want 200. Liveness must not be derived "+
			"from a dependency (ADR-0024).", mcp.LivePath, code)
	}
	if !live.Alive {
		t.Errorf("%s answered and reported alive=false", mcp.LivePath)
	}
	if len(live.Dependencies) != 0 {
		t.Errorf("%s reported %d dependencies; it must contact none",
			mcp.LivePath, len(live.Dependencies))
	}
	if live.Version == "" {
		t.Errorf("%s reports no version", mcp.LivePath)
	}

	// --- /readyz names the one that is down -------------------------------
	var ready readinessWire
	code := getJSON(t, base+mcp.ReadyPath, &ready)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("GET %s = %d with Sigstore unreachable, want 503 (IP §6.6)", mcp.ReadyPath, code)
	}
	if ready.Ready {
		t.Errorf("%s reports ready=true while a dependency is unreachable", mcp.ReadyPath)
	}
	if len(ready.Dependencies) != len(mcp.Dependencies()) {
		t.Fatalf("%s reported %d dependencies, want one per IP §6.6 dependency (%d): %+v",
			mcp.ReadyPath, len(ready.Dependencies), len(mcp.Dependencies()), ready.Dependencies)
	}

	seen := map[string]bool{}
	for _, dep := range ready.Dependencies {
		seen[dep.Dependency] = dep.Reachable
		if dep.LatencyMS < 0 {
			t.Errorf("%s reports a negative latency for %s", mcp.ReadyPath, dep.Dependency)
		}
		switch dep.Dependency {
		case string(mcp.DependencySigstore):
			if dep.Reachable {
				t.Errorf("%s reports Sigstore reachable; this stack has none and the server is "+
					"pointed at a closed port", mcp.ReadyPath)
			}
			if dep.Class != string(mcp.ClassSigningUnavailable) &&
				dep.Class != string(mcp.ClassTransparencyUnavailable) {
				t.Errorf("the Sigstore failure is %q, want %s or %s (IP §6.3 gives the two "+
					"halves separate classes)", dep.Class,
					mcp.ClassSigningUnavailable, mcp.ClassTransparencyUnavailable)
			}
			if dep.Detail == "" {
				t.Errorf("the Sigstore failure carries no detail; an operator has nothing to act on")
			}
		default:
			// SPIRE and the ledger are real and up. This is the half MCP-012
			// exists for: one outage must not make the others LOOK broken.
			if !dep.Reachable {
				t.Errorf("%s reports %s unreachable (%s: %s). It is up in this stack; a report "+
					"that goes uniformly red during an incident names the wrong systems.",
					mcp.ReadyPath, dep.Dependency, dep.Class, dep.Detail)
			}
			if dep.Class != "" {
				t.Errorf("%s is reachable and carries error_class %q", dep.Dependency, dep.Class)
			}
		}
	}
	for _, want := range mcp.Dependencies() {
		if _, ok := seen[string(want)]; !ok {
			t.Errorf("%s does not report on %s", mcp.ReadyPath, want)
		}
	}

	t.Logf("%s: ready=%v, dependencies=%+v", mcp.ReadyPath, ready.Ready, ready.Dependencies)

	// --- the endpoints are a read and nothing else ------------------------
	postCtx, cancelPost := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelPost()
	req, err := http.NewRequestWithContext(postCtx, http.MethodPost, base+mcp.ReadyPath, nil)
	if err != nil {
		t.Fatalf("build a POST: %v", err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", mcp.ReadyPath, err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST %s = %d, want 405. This process holds SPIRE admin (IP §1) and a health "+
			"surface that accepted a body would be a second door into it.",
			mcp.ReadyPath, res.StatusCode)
	}
}

// TestServeRunsUnderAnAppendOnlyDatabaseRole checks that the core can
// register and retire through the gateway on the shipped grants. The same
// startup guard refuses the owning role, and PostgreSQL refuses a DELETE
// issued directly under the appender role.
func TestServeRunsUnderAnAppendOnlyDatabaseRole(t *testing.T) {
	c := requireCrashCampaign(t)

	role := fmt.Sprintf("innsegl_appender_%d", time.Now().UnixNano()%1000000)
	password := "least-privilege"
	appendOnlyDSN := grantAppendOnlyRole(t, c.dsn, role, password)

	upstream, modelCA, _ := startGatewayCrashModel(t)
	session := uuid.NewString()
	d, client := c.startCrashGateway(t, c.stack.socatAddr, upstream, modelCA, session,
		"-dsn", appendOnlyDSN, "-require-append-only-role")
	defer func() {
		if t.Failed() {
			t.Logf("core output:\n%s", d.stderr.String())
		}
	}()
	client.stateWorkspace(t)
	client.requirePost(t, "/v1/messages", http.StatusOK, gatewayCrashMessage())

	if log := d.stderr.String(); !strings.Contains(log, "append-only") {
		t.Errorf("the server did not report its database role at start-up. stderr:\n%s", log)
	}
	mappings, err := gateway.OpenPostgresMappingStore(t.Context(), c.dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mappings.Close)
	mapping, found, err := mappings.BySessionAgent(t.Context(), session, crashGatewayAgent)
	if err != nil || !found {
		t.Fatalf("the gateway did not persist its session mapping: found=%t, error=%v", found, err)
	}
	if got := countEvents(c.chain(t), event.EventTypeRunRegistered, mapping.RunID); got != 1 {
		t.Fatalf("run %s has %d registration events, want one", mapping.RunID, got)
	}
	ref := spire.RunRef{AgentType: crashGatewayAgent, TaskID: crashGatewayTask, RunID: mapping.RunID}
	if !c.hasEntry(t, ref) {
		t.Fatalf("SPIRE holds no entry for %s", mapping.RunID)
	}
	t.Logf("role %q appended run_registered for %s and created its SPIRE entry", role, mapping.RunID)

	client.requirePost(t, "/_gateway/session-end", http.StatusNoContent, map[string]string{"session_id": session})
	// The gateway sweeps end signals every 30 seconds. The crash harness's
	// shorter polling budget is intended for already-started calls.
	var lastLookup error
	if !waitFor(50*time.Second, func() bool {
		_, exists, lookupErr := c.admin.LookupRun(t.Context(), ref)
		lastLookup = lookupErr
		return lookupErr == nil && !exists
	}) {
		t.Fatalf("the gateway did not retire %s under the append-only role: %v", mapping.RunID, lastLookup)
	}
	if got := countEvents(c.chain(t), event.EventTypeRunRetired, mapping.RunID); got != 1 {
		t.Fatalf("run %s has %d retirement events, want one", mapping.RunID, got)
	}

	// --- and cannot unmake what it wrote -----------------------------------
	requireDeleteRefused(t, appendOnlyDSN, role)

	d.reap()

	// --- the owning role is refused when the flag is set --------------------
	code, stderr := runServeToCompletion(t, c, "-dsn", c.dsn, "-require-append-only-role")
	if code == 0 {
		t.Fatalf("`innsegl serve -require-append-only-role` started under the OWNING role, "+
			"which holds DELETE on innsegl.events. stderr:\n%s", stderr)
	}
	if !strings.Contains(stderr, "DELETE") {
		t.Errorf("the refusal does not name what the role holds; an operator has nothing to "+
			"act on. stderr:\n%s", stderr)
	}
	t.Logf("the owning role is refused with -require-append-only-role, exit %d", code)
}

// grantAppendOnlyRole creates the role doc 05 §1 describes and returns a DSN
// for it. Its grants are the SHIPPED ones: deploy/compose/innsegl/appendonly.sql,
// the file db-init applies to the appender every deployment's core connects
// as, with psql's :"role" and :"db" filled in. This test once wrote its own
// list, which drifted from that file when migration 0016 added tables the
// core reads at start (ADR-0080): production was granted them and this role
// was not. One file now decides both.
func grantAppendOnlyRole(t *testing.T, ownerDSN, role, password string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	conn, err := pgx.Connect(ctx, ownerDSN)
	if err != nil {
		t.Fatalf("connect as the owner: %v", err)
	}
	defer func() { _ = conn.Close(context.Background()) }()

	database := databaseOf(t, ownerDSN)
	shipped, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy", "compose", "innsegl", "appendonly.sql"))
	if err != nil {
		t.Fatalf("read the shipped grants: %v", err)
	}
	grants := strings.NewReplacer(
		`:"role"`, pgx.Identifier{role}.Sanitize(),
		`:"db"`, pgx.Identifier{database}.Sanitize(),
	).Replace(string(shipped))
	if strings.Contains(grants, `:"`) {
		t.Fatalf("appendonly.sql uses a psql variable this test does not fill in")
	}
	if _, err := conn.Exec(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s'", role, password)); err != nil {
		t.Fatalf("create the role: %v", err)
	}
	// One simple-protocol Exec: the file is a script of statements.
	if _, err := conn.Exec(ctx, grants); err != nil {
		t.Fatalf("apply appendonly.sql to %s: %v", role, err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancelCleanup := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancelCleanup()
		cleanup, cerr := pgx.Connect(cleanupCtx, ownerDSN)
		if cerr != nil {
			return
		}
		defer func() { _ = cleanup.Close(context.Background()) }()
		// A role that outlives its test is noise in a shared container, not a
		// failure of anything this case asserts, so a cleanup that cannot run
		// is reported and does not fail the test.
		for _, stmt := range []string{
			fmt.Sprintf("REASSIGN OWNED BY %s TO %s", role, pgUser),
			fmt.Sprintf("DROP OWNED BY %s", role),
			fmt.Sprintf("DROP ROLE IF EXISTS %s", role),
		} {
			if _, derr := cleanup.Exec(cleanupCtx, stmt); derr != nil {
				t.Logf("warning: cleaning up %s: %s: %v", role, stmt, derr)
			}
		}
	})

	return fmt.Sprintf("postgres://%s:%s@127.0.0.1:%s/%s?sslmode=disable",
		role, password, pgPort, database)
}

// databaseOf reads the database name out of a DSN this file built.
func databaseOf(t *testing.T, dsn string) string {
	t.Helper()
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("parse %q: %v", dsn, err)
	}
	return cfg.Database
}

// requireDeleteRefused proves the role cannot unmake a written event, over a
// raw connection that bypasses every Go guard.
//
// The append-only TRIGGER would refuse this too, with SQLSTATE IN001. The
// refusal wanted here is the PRIVILEGE one — SQLSTATE 42501 — because that is
// the one a superuser cannot switch off, and it is what "runs under a role that
// can append but not delete" actually means.
func requireDeleteRefused(t *testing.T, dsn, role string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect as %s: %v", role, err)
	}
	defer func() { _ = conn.Close(context.Background()) }()

	_, err = conn.Exec(ctx, "DELETE FROM innsegl.events")
	if err == nil {
		t.Fatalf("role %s deleted from innsegl.events. doc 05 §1 requires a role that can "+
			"append and not delete, and I4 requires the record to be permanent.", role)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		t.Fatalf("DELETE as %s failed with %v, which is not a database refusal", role, err)
	}
	if pgErr.Code != "42501" {
		t.Errorf("DELETE as %s was refused with SQLSTATE %s (%s); want 42501, insufficient "+
			"privilege. A trigger refusal is disableable by a superuser and a privilege "+
			"refusal is not.", role, pgErr.Code, pgErr.Message)
	}
	t.Logf("DELETE as %s: SQLSTATE %s — %s", role, pgErr.Code, pgErr.Message)
}

// runServeToCompletion runs the shipped binary with extra flags and waits for
// it to exit, returning its status and stderr. It is for the cases where the
// server must REFUSE to start; c.startWith is for the ones where it must serve.
func runServeToCompletion(t *testing.T, c *campaign, extra ...string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	args := append([]string{"serve"}, c.coreArgs(c.stack.socatAddr)...)
	args = append(args, extra...)

	cmd := exec.CommandContext(ctx, c.binary, args...)
	var stderr, stdout bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Stdout = &stdout
	err := cmd.Run()

	var exitErr *exec.ExitError
	switch {
	case err == nil:
		// It started and served until the context expired, which is not a
		// refusal. Report it as exit 0 and let the caller fail.
		return 0, stderr.String()
	case errors.As(err, &exitErr):
		return exitErr.ExitCode(), stderr.String()
	default:
		t.Fatalf("running the server: %v\nstderr:\n%s", err, stderr.String())
		return -1, ""
	}
}
