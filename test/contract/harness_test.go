// SPDX-License-Identifier: Apache-2.0

package contract

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	svidv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/svid/v1"
	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"innsegl.dev/innsegl/internal/dockertest"
	"innsegl.dev/innsegl/internal/event"
	"innsegl.dev/innsegl/internal/identity"
	"innsegl.dev/innsegl/internal/ledger"
	"innsegl.dev/innsegl/internal/mcp"
	"innsegl.dev/innsegl/internal/signing"
	"innsegl.dev/innsegl/internal/spire"
)

// ---------------------------------------------------------------------------
// A real Postgres, never a mock.
//
// Three of the eleven classes are states of a real database and nothing else:
// DUPLICATE_REQUEST is a UNIQUE index answering a second claim on one
// idempotency key, RUN_ALREADY_RETIRED is a `run_retired` row on the chain,
// and LEDGER_UNAVAILABLE is IP §6.4's "Postgres down". A fake store would
// return each of them on request and prove nothing about any of them, which is
// the failure mode this issue was written against.
//
// Without Docker the tests skip with a message naming what went unproven,
// rather than passing quietly.
// ---------------------------------------------------------------------------

const (
	postgresUser     = "innsegl"
	postgresPassword = "innsegl-contract"
	postgresDB       = "innsegl"
)

// dockerSkip is set when there is no Docker daemon to ask; dockerFailure when
// Docker is present and the container still did not start (#101).
var (
	sharedPG      *pgContainer
	dockerSkip    string
	dockerFailure string
	testDBSeq     atomic.Int64
)

type pgContainer struct {
	id   string
	port string
}

func (c *pgContainer) dsn(database string) string {
	return fmt.Sprintf("postgres://%s:%s@127.0.0.1:%s/%s?sslmode=disable",
		postgresUser, postgresPassword, c.port, database)
}

func startPG(ctx context.Context) (*pgContainer, error) {
	port, err := dockertest.FreeHostPort(ctx)
	if err != nil {
		return nil, fmt.Errorf("reserve a host port: %w", err)
	}
	id, err := dockertest.Docker(ctx, "run", "--detach",
		"--publish", "127.0.0.1:"+port+":5432",
		"--env", "POSTGRES_USER="+postgresUser,
		"--env", "POSTGRES_PASSWORD="+postgresPassword,
		"--env", "POSTGRES_DB="+postgresDB,
		dockertest.PostgresImage(), "-c", "fsync=off",
	)
	if err != nil {
		return nil, err
	}
	c := &pgContainer{id: id, port: port}
	if err := c.waitReady(ctx, 90*time.Second); err != nil {
		if rerr := c.remove(); rerr != nil {
			return nil, errors.Join(err, rerr)
		}
		return nil, err
	}
	return c, nil
}

func (c *pgContainer) waitReady(ctx context.Context, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last error
	for time.Now().Before(deadline) {
		attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
		conn, err := pgx.Connect(attempt, c.dsn(postgresDB))
		if err == nil {
			err = conn.Ping(attempt)
			_ = conn.Close(attempt)
		}
		cancel()
		if err == nil {
			return nil
		}
		last = err
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("postgres in %s never became ready: %w", c.id, last)
}

// kill stops the container the hard way. IP §6.4's "Postgres down at any
// record_event" is a process that went away, not a connection that was closed
// politely, and the two do not necessarily classify the same.
func (c *pgContainer) kill(ctx context.Context) error {
	_, err := dockertest.Docker(ctx, "kill", "--signal", "SIGKILL", c.id)
	return err
}

func (c *pgContainer) remove() error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, err := dockertest.Docker(ctx, "rm", "--force", "--volumes", c.id)
	return err
}

// TestMain brings up the shared Postgres once for the whole package.
func TestMain(m *testing.M) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	if err := dockertest.Usable(ctx); err != nil {
		// The only honest skip: there is no daemon to ask.
		dockerSkip = err.Error()
	} else if pg, err := startPG(ctx); err != nil {
		// Docker is present and working and the container still did not come
		// up. That is an infrastructure FAILURE, not an absent dependency, and
		// conflating the two is #101.
		dockerSkip, dockerFailure = dockertest.StartupOutcome(
			fmt.Errorf("could not start %s: %w", dockertest.PostgresImage(), err))
	} else {
		sharedPG = pg
	}
	cancel()

	code := m.Run()

	if sharedPG != nil {
		if err := sharedPG.remove(); err != nil {
			fmt.Fprintf(os.Stderr, "warning: removing test container: %v\n", err)
		}
	}
	os.Exit(code)
}

// requirePG skips the calling test when no real Postgres is available, naming
// what went unproven. It never lets a reachability claim pass without one.
func requirePG(t *testing.T) *pgContainer {
	t.Helper()
	switch dockertest.Need(sharedPG != nil, dockerSkip, dockerFailure) {
	case dockertest.FailTest:
		t.Fatalf("the test Postgres did not come up, and Docker is present and "+
			"working: %s\n\nThis is a FAILURE and not a skip (#101). The "+
			"contract matrix is what establishes that all eleven error classes "+
			"are reachable; an infrastructure fault reported as a skip exits "+
			"zero and reports ok while not one class was reached.", dockerFailure)
	case dockertest.SkipTest:
		t.Skipf("skipping: no real Postgres (%s). "+
			"Reachability of DUPLICATE_REQUEST, RUN_ALREADY_RETIRED and LEDGER_UNAVAILABLE "+
			"is a claim about a real database and is unproven without one; "+
			"start Docker, or set INNSEGL_TEST_POSTGRES_IMAGE, and re-run.",
			dockerSkip)
	case dockertest.Proceed:
	}
	return sharedPG
}

func testCtx(t *testing.T, d time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

// freshDSN creates an empty database inside c. One database per stack:
// ADR-0005 scopes a chain to a database, so this is a chain and an idempotency
// key space per test.
func freshDSN(t *testing.T, c *pgContainer) string {
	t.Helper()
	name := fmt.Sprintf("contract_%d_%d", os.Getpid()%100000, testDBSeq.Add(1))

	ctx := testCtx(t, 30*time.Second)
	admin, err := pgx.Connect(ctx, c.dsn(postgresDB))
	if err != nil {
		t.Fatalf("connect to %s: %v", postgresDB, err)
	}
	defer func() { _ = admin.Close(ctx) }()

	if _, err := admin.Exec(ctx, `CREATE DATABASE "`+name+`"`); err != nil {
		t.Fatalf("create database %s: %v", name, err)
	}
	return c.dsn(name)
}

// openLedger migrates a fresh database and returns the real store on it.
// The idempotency table ships in the same embedded migration set (0002), so
// one runner gives both.
func openLedger(t *testing.T, dsn string) *ledger.Store {
	t.Helper()
	ctx := testCtx(t, 60*time.Second)
	s, err := ledger.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("ledger.Open: %v", err)
	}
	t.Cleanup(s.Close)
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("ledger.Migrate: %v", err)
	}
	return s
}

func newPool(t *testing.T, dsn string) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(testCtx(t, 30*time.Second), dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// ---------------------------------------------------------------------------
// The run directory, over the real chain.
//
// internal/mcp declares CredentialRuns and ships no implementation of it — the
// component that reads `run_registered` and `run_retired` back out of the
// ledger has not been written yet (see the report for RM-028). This is that
// reader, kept deliberately dumb: it scans the chain and believes nothing it
// did not read there. RUN_NOT_FOUND and RUN_ALREADY_RETIRED therefore come
// from what register_agent and retire_agent actually wrote, not from a switch
// in a double.
// ---------------------------------------------------------------------------

type ledgerRuns struct{ store *ledger.Store }

func (d ledgerRuns) CredentialRun(ctx context.Context, runID string) (mcp.CredentialRun, bool, error) {
	head, err := d.store.Head(ctx)
	if err != nil {
		return mcp.CredentialRun{}, false, err
	}
	if head.IsEmpty() {
		return mcp.CredentialRun{}, false, nil
	}
	records, err := d.store.Events(ctx, 1, head.Position)
	if err != nil {
		return mcp.CredentialRun{}, false, err
	}

	var (
		run   mcp.CredentialRun
		found bool
	)
	for _, rec := range records {
		if id, ok := rec[event.FieldRunID].(string); !ok || id != runID {
			continue
		}
		kind, isString := rec[event.FieldEventType].(string)
		if !isString {
			return mcp.CredentialRun{}, false, fmt.Errorf("an event for %q carries no event_type", runID)
		}
		switch kind {
		case event.EventTypeRunRegistered:
			spiffeID, isString := rec[event.FieldSpiffeID].(string)
			if !isString {
				return mcp.CredentialRun{}, false,
					fmt.Errorf("run_registered for %q carries no spiffe_id", runID)
			}
			agentType, taskID, ok := splitRunIdentity(spiffeID, runID)
			if !ok {
				return mcp.CredentialRun{}, false,
					fmt.Errorf("run_registered for %q carries the unusable spiffe_id %q", runID, spiffeID)
			}
			run.RunID, run.SPIFFEID, run.AgentType, run.TaskID = runID, spiffeID, agentType, taskID
			found = true
		case event.EventTypeRunRetired:
			raw, ok := rec[event.FieldTS].(string)
			if !ok {
				return mcp.CredentialRun{}, false, fmt.Errorf("run_retired for %q carries no ts", runID)
			}
			ts, perr := event.ParseTimestamp(raw)
			if perr != nil {
				return mcp.CredentialRun{}, false, perr
			}
			// IP §4 requires every later call to be answered with the
			// ORIGINAL instant, so the earliest wins.
			if run.RetiredAt.IsZero() || ts.Time().Before(run.RetiredAt) {
				run.RetiredAt = ts.Time()
			}
		}
	}
	if !found {
		return mcp.CredentialRun{}, false, nil
	}
	return run, true, nil
}

// splitRunIdentity reads {agent-type} and {task-id} out of a run's SPIFFE ID.
// The grammar is doc 01 §1's:
// spiffe://{trust-domain}/agent/{agent-type}/{task-id}/{run-id}.
func splitRunIdentity(spiffeID, runID string) (agentType, taskID string, ok bool) {
	_, rest, found := strings.Cut(spiffeID, "/agent/")
	if !found {
		return "", "", false
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 3 || parts[2] != runID {
		return "", "", false
	}
	return parts[0], parts[1], true
}

// ---------------------------------------------------------------------------
// A stand-in SPIRE server, one type behind all three SPIRE seams.
//
// It is not a mock that answers a class on request. It holds entries, and the
// tools' SPIRE-shaped outcomes fall out of whether an entry is there: a second
// RegisterRun for one run is DUPLICATE_REQUEST because the entry exists, and
// RequireActiveRun is RUN_NOT_FOUND because it does not. Both mirror
// internal/spire exactly — spire/client.go's classifyAdmin maps
// codes.AlreadyExists to DUPLICATE_REQUEST and codes.NotFound to
// RUN_NOT_FOUND, and spire/entries.go:296 is the RUN_NOT_FOUND
// RequireActiveRun raises when the server holds no entry.
//
// `fail` injects a transport outcome the shipped client would classify. Its
// values are drawn from adminClassifierRange, which is transcribed from
// classifyAdmin rather than read from it.
// ---------------------------------------------------------------------------

type fakeSPIRE struct {
	mu          sync.Mutex
	trustDomain string
	entries     map[string]spire.Entry
	ttl         time.Duration

	// failRegister, failLookup, failRequire and failRetire are returned in
	// place of the operation when non-nil.
	failRegister error
	failLookup   error
	failRequire  error
	failRetire   error

	// vanishOnLookup makes LookupRun report no entry immediately after
	// RegisterRun reported one: the "SPIRE said the entry exists and then said
	// it does not" window register_agent fails closed on.
	vanishOnLookup bool

	// duplicateOnRegister makes the first RegisterRun of a run report
	// DUPLICATE_REQUEST, which is what SPIRE answers when an EARLIER
	// EXECUTION of this same call already created the entry — ADR-0017 §5's
	// claim whose lease ran out and was taken over. It is the only way to
	// reach that branch without crashing a replica, which is MCP-011's job.
	duplicateOnRegister bool
}

func newFakeSPIRE(trustDomain string) *fakeSPIRE {
	return &fakeSPIRE{
		trustDomain: trustDomain,
		entries:     map[string]spire.Entry{},
		ttl:         time.Hour,
	}
}

func (f *fakeSPIRE) TrustDomain() string { return f.trustDomain }

func (f *fakeSPIRE) RegisterRun(_ context.Context, reg spire.Registration) (spire.Entry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failRegister != nil {
		return spire.Entry{}, stampRun(f.failRegister, reg.Run.RunID)
	}
	id, err := reg.Run.SPIFFEID(f.trustDomain)
	if err != nil {
		return spire.Entry{}, err
	}
	if _, exists := f.entries[reg.Run.RunID]; exists || f.duplicateOnRegister {
		return spire.Entry{}, &spire.Error{
			Class: spire.ClassDuplicateRequest, Op: "register_agent", RunID: reg.Run.RunID,
			Message: "entry already exists", Retryable: false,
		}
	}
	entry := spire.Entry{
		ID: "entry-" + reg.Run.RunID, SPIFFEID: id, ParentID: reg.ParentID,
		Selectors: reg.Selectors, TTL: f.ttl,
	}
	f.entries[reg.Run.RunID] = entry
	return entry, nil
}

func (f *fakeSPIRE) LookupRun(_ context.Context, run spire.RunRef) (spire.Entry, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failLookup != nil {
		return spire.Entry{}, false, f.failLookup
	}
	if f.vanishOnLookup {
		return spire.Entry{}, false, nil
	}
	entry, ok := f.entries[run.RunID]
	return entry, ok, nil
}

func (f *fakeSPIRE) RequireActiveRun(_ context.Context, run spire.RunRef) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failRequire != nil {
		return f.failRequire
	}
	if _, ok := f.entries[run.RunID]; !ok {
		// spire/entries.go:296, verbatim in class and flag.
		return &spire.Error{
			Class: spire.ClassRunNotFound, Op: "require_active_run", RunID: run.RunID,
			Message: "SPIRE holds no registration entry for " + run.RunID, Retryable: false,
		}
	}
	return nil
}

func (f *fakeSPIRE) RetireRun(_ context.Context, run spire.RunRef) (spire.Retirement, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failRetire != nil {
		return spire.Retirement{}, stampRun(f.failRetire, run.RunID)
	}
	entry, ok := f.entries[run.RunID]
	delete(f.entries, run.RunID)
	return spire.Retirement{EntryID: entry.ID, Deleted: ok}, nil
}

// stampRun mirrors spire/entries.go's withRun: a classified error raised
// before the run was known is stamped with it on the way out, so an injected
// failure carries the run id a real one would.
func stampRun(err error, runID string) error {
	var e *spire.Error
	if !errors.As(err, &e) || e.RunID != "" {
		return err
	}
	stamped := *e
	stamped.RunID = runID
	return &stamped
}

// deleteEntry removes a run's entry behind the MCP's back — a reaper, an
// operator, or the deletion half of a retirement whose record never landed.
func (f *fakeSPIRE) deleteEntry(runID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.entries, runID)
}

func (f *fakeSPIRE) hasEntry(runID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.entries[runID]
	return ok
}

// ---------------------------------------------------------------------------
// The minter: the SHIPPED mcp.NewSPIREMinter over a fake gRPC connection.
//
// This is the one SPIRE path a test can drive through the production
// classifier without a container, because NewSPIREMinter takes a
// grpc.ClientConnInterface. Everything mcp's credentialMintError decides — the
// code-to-class map, the narrowing of `retryable`, the refusal of a token with
// no expiry — is exercised for real; only the wire underneath is a double.
// ---------------------------------------------------------------------------

type fakeConn struct {
	mu     sync.Mutex
	err    error
	token  string
	id     string
	expiry time.Time
}

func (c *fakeConn) Invoke(_ context.Context, _ string, _, reply any, _ ...grpc.CallOption) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	resp, ok := reply.(*svidv1.MintJWTSVIDResponse)
	if !ok {
		return fmt.Errorf("contract harness: unexpected reply type %T", reply)
	}
	trustDomain, path, found := strings.Cut(strings.TrimPrefix(c.id, "spiffe://"), "/")
	if !found {
		return fmt.Errorf("contract harness: %q is not a SPIFFE ID", c.id)
	}
	var expiresAt int64
	if !c.expiry.IsZero() {
		expiresAt = c.expiry.Unix()
	}
	resp.Svid = &types.JWTSVID{
		Token:     c.token,
		Id:        &types.SPIFFEID{TrustDomain: trustDomain, Path: "/" + path},
		ExpiresAt: expiresAt,
	}
	return nil
}

func (c *fakeConn) NewStream(context.Context, *grpc.StreamDesc, string, ...grpc.CallOption) (grpc.ClientStream, error) {
	return nil, errors.New("contract harness: streaming is not part of the MintJWTSVID surface")
}

func (c *fakeConn) set(mutate func(*fakeConn)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	mutate(c)
}

// failWith makes the next mint fail with a gRPC status code.
func (c *fakeConn) failWith(code codes.Code, msg string) {
	c.set(func(f *fakeConn) { f.err = status.Error(code, msg) })
}

// ---------------------------------------------------------------------------
// The stack: four in-process operations on the ledger and idempotency store.
// ---------------------------------------------------------------------------

const (
	testTrustDomain = "innsegl.dev"
	testParentID    = "spiffe://innsegl.dev/spire/agent/x509pop/contract"
	// testIdentitySecret keys the pseudonyms. A fixture, not a credential:
	// nothing outside this test binary ever sees an identity keyed with it.
	testIdentitySecret = "contract-fixture-secret-0123456"
	testAgentType      = "fix-ci"
	testTaskID         = "jira-118"
	// ADR-0045, required members of run_registered under schema 2.
	testRepo   = "github.com/acme/api"
	testBranch = "main"
)

type stack struct {
	store       *ledger.Store
	idem        *mcp.IdempotencyStore
	spire       *fakeSPIRE
	conn        *fakeConn
	outageRunID string
	bodyDir     string
}

// newStack configures the engine operations over a fresh PostgreSQL chain.
func newStack(t *testing.T) *stack {
	t.Helper()
	return newStackOn(t, freshDSN(t, requirePG(t)))
}

func newStackOn(t *testing.T, dsn string) *stack {
	t.Helper()

	store := openLedger(t, dsn)
	idem := mcp.NewIdempotencyStore(newPool(t, dsn))
	fake := newFakeSPIRE(testTrustDomain)
	conn := &fakeConn{token: "contract.jwt.svid", expiry: time.Now().Add(5 * time.Minute)}
	runs := ledgerRuns{store: store}

	s := &stack{store: store, idem: idem, spire: fake, conn: conn, bodyDir: t.TempDir()}

	// The SHIPPED default: pseudonymous identity (RM-079, #116). The contract
	// matrix is where a tool's observable behaviour is pinned, so it is pinned
	// under the mode a deployment gets when it configures nothing. Nothing in
	// this package asserts the CONTENT of a SPIFFE ID's first two segments —
	// ledgerRuns reads them back off the ID itself, which is what every
	// consumer must now do.
	pseudonyms, err := identity.New(identity.ModePseudonymous, testIdentitySecret)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	restoreRegister, err := mcp.ConfigureRegisterAgent(mcp.RegisterAgentConfig{
		Identities: fake, Ledger: store, Idempotency: idem, ParentID: testParentID,
		Pseudonyms: pseudonyms,
	})
	if err != nil {
		t.Fatalf("ConfigureRegisterAgent: %v", err)
	}
	t.Cleanup(restoreRegister)

	if cerr := mcp.ConfigureGetCredential(mcp.CredentialConfig{
		Runs: runs, Entries: fake, Minter: mcp.NewSPIREMinter(conn), Ledger: store,
	}); cerr != nil {
		t.Fatalf("ConfigureGetCredential: %v", cerr)
	}

	restoreRetire, err := mcp.ConfigureRetireAgent(mcp.RetireAgentConfig{
		Runs: runs, Entries: fake, Ledger: store,
	})
	if err != nil {
		t.Fatalf("ConfigureRetireAgent: %v", err)
	}
	t.Cleanup(restoreRetire)

	restoreObserve, err := mcp.ConfigureObserveToolCall(mcp.ObserveToolCallConfig{
		Runs: runs, Ledger: store, Idempotency: idem, BodyDir: s.bodyDir,
	})
	if err != nil {
		t.Fatalf("ConfigureObserveToolCall: %v", err)
	}
	t.Cleanup(restoreObserve)
	return s
}

type operation string

const (
	registerOperation operation = "register"
	issueOperation    operation = "issue signing credential"
	retireOperation   operation = "retire"
	recordOperation   operation = "record tool call"
)

func expectError(t *testing.T, op operation, err error) *mcp.Error {
	t.Helper()
	var engineErr *mcp.Error
	var spireErr *spire.Error
	if !errors.As(err, &engineErr) && !errors.As(err, &spireErr) {
		t.Fatalf("%s returned %v, want a classified engine error", op, err)
	}
	return mcp.Classify(err)
}

func (s *stack) registerError(t *testing.T, in mcp.GatewayRegistration) *mcp.Error {
	t.Helper()
	_, err := mcp.RegisterRunForGateway(testCtx(t, time.Minute), in)
	return expectError(t, registerOperation, err)
}

func (s *stack) issue(t *testing.T, runID, spiffeID string) (signing.Credential, error) {
	t.Helper()
	// The engine resolves this ID itself, including against a failed ledger.
	return (mcp.SignCommitThroughGetCredential{}).IssueForSigning(testCtx(t, time.Minute),
		mcp.CredentialRun{RunID: runID, SPIFFEID: spiffeID}, "")
}

func (s *stack) issueError(t *testing.T, runID string) *mcp.Error {
	t.Helper()
	_, err := s.issue(t, runID, "")
	return expectError(t, issueOperation, err)
}

func (s *stack) retireError(t *testing.T, runID string) *mcp.Error {
	t.Helper()
	_, err := mcp.RetireRunForGateway(testCtx(t, time.Minute), runID)
	return expectError(t, retireOperation, err)
}

func (s *stack) recordError(t *testing.T, in mcp.GatewayToolCallInput) *mcp.Error {
	t.Helper()
	_, err := mcp.RecordGatewayToolCall(testCtx(t, time.Minute), in)
	return expectError(t, recordOperation, err)
}

func (s *stack) record(t *testing.T, in mcp.GatewayToolCallInput) mcp.GatewayToolCallOutput {
	t.Helper()
	out, err := mcp.RecordGatewayToolCall(testCtx(t, time.Minute), in)
	if err != nil {
		t.Fatalf("recording tool call: %v", err)
	}
	return out
}

func (s *stack) registerRun(t *testing.T, key string) mcp.GatewayRegisteredRun {
	t.Helper()
	out, err := mcp.RegisterRunForGateway(testCtx(t, time.Minute), mcp.GatewayRegistration{
		AgentType: testAgentType, TaskID: testTaskID, IdempotencyKey: key, Repo: testRepo, Branch: testBranch,
	})
	if err != nil || out.RunID == "" || out.SPIFFEID == "" || out.ExpiresAt == "" {
		t.Fatalf("registering a run: id=%q, identity=%q, expiry=%q, error=%v", out.RunID, out.SPIFFEID, out.ExpiresAt, err)
	}
	s.conn.set(func(f *fakeConn) { f.id = out.SPIFFEID })
	return out
}

func (s *stack) retireRun(t *testing.T, runID string) string {
	t.Helper()
	retiredAt, err := mcp.RetireRunForGateway(testCtx(t, time.Minute), runID)
	if err != nil {
		t.Fatalf("retiring %s: %v", runID, err)
	}
	return retiredAt
}

// appendRaw writes one event straight to the chain, bypassing the tools.
//
// It is how a run directory comes to hold an answer no tool would have written
// — the case the tools' "the directory's answer is checked, not trusted" gate
// exists for. Nothing else in this package writes to the ledger directly.
func (s *stack) appendRaw(t *testing.T, body event.Fields) {
	t.Helper()
	if _, err := s.store.Append(testCtx(t, 30*time.Second), body); err != nil {
		t.Fatalf("appending %v: %v", body[event.FieldEventType], err)
	}
}

// unknownRunID is a syntactically valid run id no chain has ever seen. It is
// spelled the way register_agent derives one, so nothing can refuse it for its
// shape rather than for its absence.
const unknownRunID = "run-00000000000000000000000000000000"

// ---------------------------------------------------------------------------
// HAR-005 — #101. Both branches of the routing rule, exercised.
//
// A routing rule nothing exercises is a routing rule nobody has checked, which
// is exactly how #101 survived in nine harnesses at once. This case pins the
// two outcomes apart: an ABSENT dependency is a skip, and anything else is a
// failure that says so.
// ---------------------------------------------------------------------------

func TestHAR005AnAbsentDependencyIsASkipAndAFaultIsAFailure(t *testing.T) {
	t.Run("no docker is a skip", func(t *testing.T) {
		t.Setenv("INNSEGL_TEST_NO_DOCKER", "1")
		err := dockertest.Usable(t.Context())
		if err == nil {
			t.Fatal("dockerUsable answered nil with INNSEGL_TEST_NO_DOCKER set")
		}
		if !errors.Is(err, dockertest.ErrDependencyAbsent) {
			t.Fatalf("%v does not wrap dockertest.ErrDependencyAbsent, so it would be routed to a "+
				"FAILURE and a developer with no Docker could not run this package", err)
		}
		skip, failure := dockertest.StartupOutcome(err)
		if skip == "" || failure != "" {
			t.Fatalf("startupOutcome(%v) = (%q, %q), want a skip and no failure", err, skip, failure)
		}
	})

	t.Run("a dependency that did not start is a failure", func(t *testing.T) {
		// The exact shape #100 produces on this machine, and the shape the CI
		// run in #101 produced: Docker is present, working, and refuses to
		// create the network because its address pools are used up.
		err := fmt.Errorf("could not start the contract matrix's postgres: %w",
			errors.New("Error response from daemon: could not find an available, "+
				"non-overlapping IPv4 address pool among the defaults to assign "+
				"to the network"))
		if errors.Is(err, dockertest.ErrDependencyAbsent) {
			t.Fatal("an exhausted Docker address pool wraps dockertest.ErrDependencyAbsent; it would " +
				"be reported as a skip and the eleven-class contract matrix would silently not run")
		}
		skip, failure := dockertest.StartupOutcome(err)
		if failure == "" || skip != "" {
			t.Fatalf("startupOutcome(%v) = (%q, %q), want a failure and no skip", err, skip, failure)
		}
	})

	t.Run("a healthy start-up is neither", func(t *testing.T) {
		if skip, failure := dockertest.StartupOutcome(nil); skip != "" || failure != "" {
			t.Fatalf("startupOutcome(nil) = (%q, %q), want both empty", skip, failure)
		}
	})

	t.Run("a failure outranks a skip", func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			up            bool
			skip, failure string
			want          dockertest.Requirement
		}{
			{"a failure outranks everything", false, "no docker", "boom", dockertest.FailTest},
			{"nothing up and no failure is a skip", false, "no docker", "", dockertest.SkipTest},
			{"a live dependency proceeds", true, "", "", dockertest.Proceed},
		} {
			if got := dockertest.Need(tc.up, tc.skip, tc.failure); got != tc.want {
				t.Errorf("%s: dockertest.Need(%v, %q, %q) = %d, want %d",
					tc.name, tc.up, tc.skip, tc.failure, got, tc.want)
			}
		}
	})
}

func (s *stack) countEvents(t *testing.T, runID, kind string) int {
	t.Helper()
	records, err := s.store.EventsForRun(testCtx(t, 30*time.Second), runID)
	if err != nil {
		t.Fatalf("reading events for %s: %v", runID, err)
	}
	count := 0
	for _, record := range records {
		if record[event.FieldEventType] == kind {
			count++
		}
	}
	return count
}
