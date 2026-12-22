// SPDX-License-Identifier: Apache-2.0

//go:build destructive

package failure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"innsegl.dev/innsegl/internal/dockertest"
	"innsegl.dev/innsegl/internal/event"
	"innsegl.dev/innsegl/internal/ledger"
	"innsegl.dev/innsegl/internal/mcp"
	"innsegl.dev/innsegl/internal/spire"
)

const (
	crashAgentType        = "crash-replay"
	v2Repo                = "github.com/acme/api"
	v2Branch              = "main"
	crashTaskID           = "mcp-011"
	crashLease            = 750 * time.Millisecond
	crashPollInterval     = time.Millisecond
	crashTriggerBudget    = 20 * time.Second
	crashSignBlindDefault = 3
	crashInProgress       = "in_progress"
	crashCompleted        = "completed"
)

type campaign struct {
	stack          *stack
	dsn            string
	store          *ledger.Store
	pool           *pgxpool.Pool
	idem           *mcp.IdempotencyStore
	admin          *spire.Client
	binary         string
	pemDir         string
	workDir        string
	seed           uint64
	rng            *deterministicRNG
	entriesAtStart []string
	expectLive     []string
	mu             sync.Mutex
	nameSeq        int
	killCount      int
}

func requireCrashCampaign(t *testing.T) *campaign {
	t.Helper()
	c := requireCrashDependencies(t)
	c.binary = buildServer(t)
	c.pemDir = c.writeAdminPEMs(t)
	return c
}

func requireCrashDependencies(t *testing.T) *campaign {
	t.Helper()

	ctx := context.Background()
	if err := dockertest.Usable(ctx); err != nil {
		requireStartup(t, err, "Crash-and-replay is a claim about what a SIGKILLed "+
			"process leaves in Postgres and in SPIRE; with neither running there is "+
			"nothing to leave anything in, and a green test here would mean nothing. "+
			"Start Docker and re-run.")
	}
	s := requireStack(t)

	// requireLedger owns the shared Postgres container (pgOnce). Calling it is
	// how this file brings that container up without a second copy of its
	// lifecycle; the store it returns is on a database of its own and is not
	// used here.
	_ = requireLedger(t)

	c := &campaign{
		stack:   s,
		workDir: t.TempDir(),
	}
	c.seed = crashSeed(t)
	c.rng = newDeterministicRNG(c.seed)
	t.Logf("MCP-011 seed %d — re-run this exact campaign with INNSEGL_CRASH_SEED=%d", c.seed, c.seed)

	c.dsn = c.freshDatabase(t)
	c.store = openCrashLedger(t, c.dsn)
	c.pool = openCrashPool(t, c.dsn)
	c.idem = mcp.NewIdempotencyStore(c.pool, mcp.WithIdempotencyLease(crashLease))
	c.admin = s.adminClient(t)
	before, err := s.allEntrySPIFFEIDs(context.Background())
	if err != nil {
		t.Fatalf("reading the SPIRE datastore before the campaign: %v", err)
	}
	c.entriesAtStart = before
	return c
}

func crashSeed(t *testing.T) uint64 {
	t.Helper()
	if raw := os.Getenv("INNSEGL_CRASH_SEED"); raw != "" {
		seed, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			t.Fatalf("INNSEGL_CRASH_SEED=%q is not a uint64: %v", raw, err)
		}
		return seed
	}
	return uint64(time.Now().UnixNano())
}

func envInt(name string, fallback int) int {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

type deterministicRNG struct {
	mu    sync.Mutex
	state uint64
}

func newDeterministicRNG(seed uint64) *deterministicRNG { return &deterministicRNG{state: seed} }

func (r *deterministicRNG) next() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state += 0x9E3779B97F4A7C15
	z := r.state
	z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
	z = (z ^ (z >> 27)) * 0x94D049BB133111EB
	return z ^ (z >> 31)
}

func (r *deterministicRNG) intn(n int) int {
	if n <= 0 {
		return 0
	}
	return int(r.next() % uint64(n))
}

func (r *deterministicRNG) duration(lo, hi time.Duration) time.Duration {
	if hi <= lo {
		return lo
	}
	return lo + time.Duration(r.next()%uint64(hi-lo))
}

func (r *deterministicRNG) shuffle(n int, swap func(i, j int)) {
	for i := n - 1; i > 0; i-- {
		swap(i, r.intn(i+1))
	}
}

func (c *campaign) countKill() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.killCount++
}

func (c *campaign) name(prefix string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nameSeq++
	return fmt.Sprintf("%s-%d-%d", prefix, c.seed%1_000_000, c.nameSeq)
}

func (c *campaign) kills() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.killCount
}

func (c *campaign) live(spiffeID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !slices.Contains(c.expectLive, spiffeID) {
		c.expectLive = append(c.expectLive, spiffeID)
	}
}

var freshDatabaseSeq atomic.Uint64

func (c *campaign) freshDatabase(t *testing.T) string {
	t.Helper()
	name := fmt.Sprintf("crash_%d_%d", os.Getpid()%100000, freshDatabaseSeq.Add(1))

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	admin, err := pgx.Connect(ctx, pgDSN(pgPort, pgDatabase))
	if err != nil {
		t.Fatalf("connect to %s: %v", pgDatabase, err)
	}
	_, err = admin.Exec(ctx, `CREATE DATABASE "`+name+`"`)
	closeErr := admin.Close(ctx)
	if err != nil {
		t.Fatalf("create database %s: %v", name, err)
	}
	if closeErr != nil {
		t.Fatalf("close admin connection: %v", closeErr)
	}
	return pgDSN(pgPort, name)
}

func openCrashLedger(t *testing.T, dsn string) *ledger.Store {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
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

func openCrashPool(t *testing.T, dsn string) *pgxpool.Pool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

var (
	serverOnce   sync.Once
	serverPath   string
	serverErr    error
	serverOutDir string
)

func buildServer(t *testing.T) string {
	t.Helper()
	serverOnce.Do(func() {
		dir, err := os.MkdirTemp("", "innsegl-serve-")
		if err != nil {
			serverErr = err
			return
		}
		serverOutDir = dir
		out := filepath.Join(dir, "innsegl")
		wd, err := os.Getwd()
		if err != nil {
			serverErr = err
			return
		}
		root := filepath.Dir(filepath.Dir(wd))
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "go", "build", "-o", out, "./cmd/innsegl")
		cmd.Dir = root
		if b, err := cmd.CombinedOutput(); err != nil {
			serverErr = fmt.Errorf("build ./cmd/innsegl: %w: %s", err, b)
			return
		}
		serverPath = out
	})
	if serverErr != nil {
		t.Fatalf("MCP-011 needs a process to kill: %v", serverErr)
	}
	t.Cleanup(func() {
		// Left until the process exits: every campaign in this binary shares it.
	})
	return serverPath
}

func (c *campaign) writeAdminPEMs(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	out, err := c.stack.spireLocal(ctx, "x509", "mint", "-spiffeID", failureAdminID, "-ttl", "2h")
	if err != nil {
		t.Fatalf("mint the admin SVID for the server: %v", err)
	}
	svidPEM, keyPEM, rootsPEM, err := parseMint(out)
	if err != nil {
		t.Fatalf("parse `x509 mint` output: %v", err)
	}

	dir := filepath.Join(c.workDir, "admin")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	for name, body := range map[string]string{
		"svid.pem": svidPEM, "key.pem": keyPEM, "bundle.pem": rootsPEM,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

type daemon struct {
	cmd *exec.Cmd
	// pgid is the daemon's process group, which every process it starts
	// inherits. Zero only if Setpgid failed. See launch.
	addr   string
	stderr *lockedBuffer
	stdout *lockedBuffer
	dead   bool
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

func (c *campaign) coreArgs(spireAddr string) []string {
	return []string{
		"-dsn", c.dsn,
		"-spire-address", spireAddr,
		"-trust-domain", failureTrustDomain,
		"-spire-server-id", failureServerID,
		"-parent-id", c.stack.parentID,
		"-svid", filepath.Join(c.pemDir, "svid.pem"),
		"-key", filepath.Join(c.pemDir, "key.pem"),
		"-bundle", filepath.Join(c.pemDir, "bundle.pem"),
		"-health-listen", "127.0.0.1:0",
		"-idempotency-lease", crashLease.String(),
		// Required configuration that this campaign does not exercise: they
		// are read only by /readyz, which nothing here calls. A closed port is
		// the honest value — there is no Sigstore in this stack, and pointing
		// them at a real one would be the only untrue thing in this command.
		"-fulcio-url", "http://127.0.0.1:1",
		"-rekor-url", "http://127.0.0.1:1",
		// register_agent floods are MCP-013's subject, not this campaign's;
		// an unmetered tool is what the crash windows are measured against.
		"-register-rate-calls", "0",
		// Identity mode `literal` (RM-079, #116). This campaign composes and
		// looks up SPIFFE IDs from the agent type and task it passed in,
		// and the crash windows it measures are about the
		// ledger, the idempotency store and the SPIRE entry, not about what
		// the identity says. PRI-003 and PRI-004 measure `pseudonymous`.
		"-identity-mode", "literal",
	}
}

func (c *campaign) launch(t *testing.T, args ...string) *daemon {
	t.Helper()
	return c.launchWithEnv(t, nil, args...)
}

func (c *campaign) launchWithEnv(t *testing.T, env []string, args ...string) *daemon {
	t.Helper()
	addrFile := filepath.Join(c.workDir, c.name("addr"))

	// context.Background rather than the test's: CommandContext kills the
	// child when the context ends, and the ONE thing that may kill this child
	// is the SIGKILL below, whose wait status the harness then reads back.
	cmd := exec.CommandContext(context.Background(), c.binary,
		append([]string{"serve", "-addr-file", addrFile}, args...)...)
	stderr, stdout := &lockedBuffer{}, &lockedBuffer{}
	cmd.Stderr, cmd.Stdout = stderr, stdout
	cmd.Env = append(os.Environ(), env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting `innsegl serve`: %v", err)
	}
	d := &daemon{cmd: cmd, stderr: stderr, stdout: stdout}
	t.Cleanup(func() { d.reap() })

	deadline := time.Now().Add(60 * time.Second)
	for {
		raw, err := os.ReadFile(addrFile)
		if err == nil && len(raw) > 0 {
			d.addr = string(raw)
			return d
		}
		if cmd.ProcessState != nil {
			t.Fatalf("`innsegl serve` exited before it served: %s", stderr.String())
		}
		if time.Now().After(deadline) {
			t.Fatalf("`innsegl serve` never published its address; stderr:\n%s", stderr.String())
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (d *daemon) kill(t *testing.T) {
	t.Helper()
	if d.dead {
		return
	}
	if err := d.cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL: %v", err)
	}
	err := d.cmd.Wait()
	d.dead = true

	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("`innsegl serve` exited with %v, not by a signal; MCP-011 is about a process the "+
			"operating system removed, and this one left on its own. stderr:\n%s",
			err, d.stderr.String())
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok {
		t.Fatalf("no wait status for `innsegl serve`: %T", exitErr.Sys())
	}
	if !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("`innsegl serve` exited with %v; MCP-011 requires SIGKILL. stderr:\n%s",
			exitErr.ProcessState, d.stderr.String())
	}
}

func (d *daemon) reap() {
	if d.dead || d.cmd.Process == nil {
		return
	}
	d.dead = true
	if err := d.cmd.Process.Kill(); err != nil {
		fmt.Fprintf(os.Stderr, "warning: killing the server: %v\n", err)
		return
	}
	var exitErr *exec.ExitError
	if err := d.cmd.Wait(); err != nil && !errors.As(err, &exitErr) {
		fmt.Fprintf(os.Stderr, "warning: reaping the server: %v\n", err)
	}
}

func (c *campaign) chain(t *testing.T) []event.Fields {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	head, err := c.store.Head(ctx)
	if err != nil {
		t.Fatalf("ledger Head: %v", err)
	}
	if head.IsEmpty() {
		return nil
	}
	records, err := c.store.Events(ctx, 1, head.Position)
	if err != nil {
		t.Fatalf("ledger Events: %v", err)
	}
	return records
}

// settled waits until no other session of the campaign's database is in the
// middle of a statement or a transaction.
//
// A SIGKILLed core can leave one behind. An append is a transaction that ends
// in COMMIT; a COMMIT the server has already received is carried out although
// the client is gone, and becomes visible a moment later. A test that reads
// the chain straight after the kill can read it before that, and then count
// the killed request's own event as the work of whatever ran next. Seen on a
// CI run: CMT-011 reported that a refused signing request had issued a
// credential, when the refusal is made before a credential can be asked for.
//
// So a baseline taken after a kill is taken after this. A session the dead
// core held in an open transaction is ended by the server when it finds the
// client gone; one in a COMMIT finishes it. Either way it stops being busy.
func (c *campaign) settled(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	const busySessions = `SELECT count(*) FROM pg_stat_activity
		WHERE datname = current_database() AND pid <> pg_backend_pid()
		  AND backend_type = 'client backend' AND state IS DISTINCT FROM 'idle'`
	for {
		var busy int
		if err := c.pool.QueryRow(ctx, busySessions).Scan(&busy); err != nil {
			t.Fatalf("asking the database which sessions are still at work: %v", err)
		}
		if busy == 0 {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("%d database sessions were still at work 60 s after the kill", busy)
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func countEvents(records []event.Fields, eventType, runID string) int {
	n := 0
	for _, rec := range records {
		if kind, ok := rec[event.FieldEventType].(string); !ok || kind != eventType {
			continue
		}
		if id, ok := rec[event.FieldRunID].(string); !ok || id != runID {
			continue
		}
		n++
	}
	return n
}

func (c *campaign) idemRecord(t *testing.T, key string) (mcp.Record, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rec, found, err := c.idem.Lookup(ctx, key)
	if err != nil {
		t.Fatalf("idempotency Lookup(%q): %v", key, err)
	}
	return rec, found
}

func (c *campaign) hasEntry(t *testing.T, run spire.RunRef) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, found, err := c.admin.LookupRun(ctx, run)
	if err != nil {
		t.Fatalf("LookupRun(%+v): %v", run, err)
	}
	return found
}

func (c *campaign) waitForState(t *testing.T, trigger func(context.Context) (bool, error)) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), crashTriggerBudget)
	defer cancel()
	for {
		ok, err := trigger(ctx)
		if err != nil {
			t.Fatalf("polling for the state to interrupt: %v", err)
		}
		if ok {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(crashPollInterval):
		}
	}
}

func decodeInto(t *testing.T, v any, out any) {
	t.Helper()
	body, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("re-encoding a reply: %v", err)
	}
	if err := json.Unmarshal(body, out); err != nil {
		t.Fatalf("reply %s is not the documented shape: %v", body, err)
	}
}

type registerReply struct {
	SPIFFEID  string `json:"spiffe_id"`
	RunID     string `json:"run_id"`
	ExpiresAt string `json:"expires_at"`
}

func (c *campaign) strata(window time.Duration, n int) []time.Duration {
	if n < 1 {
		n = 1
	}
	width := window / time.Duration(n)
	out := make([]time.Duration, 0, n)
	for i := range n {
		lo := time.Duration(i) * width
		out = append(out, c.rng.duration(lo, lo+width))
	}
	c.rng.shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

func countKeyed(records []event.Fields, key string) int {
	n := 0
	for _, rec := range records {
		if k, ok := rec[event.FieldIdempotencyKey].(string); ok && k == key {
			n++
		}
	}
	return n
}

const lockWaiterSQL = `
SELECT count(*)
  FROM pg_stat_activity
 WHERE datname = current_database()
   AND pid <> pg_backend_pid()
   AND state = 'active'
   AND wait_event_type = 'Lock'
   AND query ILIKE '%status = ''completed''%'`

func (c *campaign) parkedOnTheReply(t *testing.T, key string) (func(context.Context) (bool, error), func()) {
	t.Helper()
	var (
		conn   *pgxpool.Conn
		tx     pgx.Tx
		locked bool
		spent  bool
	)
	release := func() {
		if tx != nil {
			rollBack(tx)
			tx = nil
		}
		if conn != nil {
			conn.Release()
			conn = nil
		}
	}

	trigger := func(ctx context.Context) (bool, error) {
		if spent {
			return true, nil
		}
		if !locked {
			rec, found, err := c.idem.Lookup(ctx, key)
			if err != nil || !found {
				return false, err
			}
			acquired, status, err := c.lockRow(ctx, key, &conn, &tx)
			if err != nil {
				return false, err
			}
			if !acquired {
				return false, nil
			}
			locked = true
			if status == crashCompleted || rec.Status == crashCompleted {
				// The server got there first. Signal now: the shot lands
				// where it lands and aim tries again.
				spent = true
				return true, nil
			}
			return false, nil
		}
		var waiters int
		if err := c.pool.QueryRow(ctx, lockWaiterSQL).Scan(&waiters); err != nil {
			return false, err
		}
		return waiters > 0, nil
	}
	return trigger, release
}

func rollBack(tx pgx.Tx) {
	if err := tx.Rollback(context.Background()); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
		fmt.Fprintf(os.Stderr, "warning: rolling back the lock-holding transaction: %v\n", err)
	}
}

func (c *campaign) lockRow(ctx context.Context, key string, conn **pgxpool.Conn, tx *pgx.Tx) (bool, string, error) {
	acquire, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	got, err := c.pool.Acquire(acquire)
	if err != nil {
		return false, "", err
	}
	opened, err := got.Begin(acquire)
	if err != nil {
		got.Release()
		return false, "", err
	}
	var status string
	err = opened.QueryRow(acquire,
		`SELECT status FROM innsegl.idempotency WHERE idempotency_key = $1 FOR UPDATE`, key).Scan(&status)
	if err != nil {
		rollBack(opened)
		got.Release()
		if errors.Is(err, context.DeadlineExceeded) {
			// Somebody else has the row. Try again on the next poll.
			return false, "", nil
		}
		return false, "", err
	}
	*conn, *tx = got, opened
	return true, status, nil
}

func (c *campaign) pruneIdempotency(t *testing.T, key string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tag, err := c.pool.Exec(ctx, `DELETE FROM innsegl.idempotency WHERE idempotency_key = $1`, key)
	if err != nil {
		t.Fatalf("pruning the completed row for %q: %v", key, err)
	}
	if tag.RowsAffected() != 1 {
		t.Fatalf("pruning the completed row for %q removed %d rows, want 1", key, tag.RowsAffected())
	}
}

type stallingProxy struct {
	ln       net.Listener
	target   string
	armed    atomic.Bool
	held     atomic.Int64
	closed   atomic.Bool
	closing  chan struct{}
	released chan struct{}
}

func (c *campaign) stallingProxyToSPIRE(t *testing.T) *stallingProxy {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for the stalling proxy: %v", err)
	}
	p := &stallingProxy{ln: ln, target: c.stack.socatAddr, closing: make(chan struct{}), released: make(chan struct{})}
	go p.accept()
	t.Cleanup(p.close)
	return p
}

func (p *stallingProxy) addr() string { return p.ln.Addr().String() }

func (p *stallingProxy) arm() { p.armed.Store(true) }

func (p *stallingProxy) resume() { close(p.released) }

func (p *stallingProxy) withheld() int64 { return p.held.Load() }

func (p *stallingProxy) accept() {
	for {
		client, err := p.ln.Accept()
		if err != nil {
			return
		}
		go p.serve(client)
	}
}

func (p *stallingProxy) serve(client net.Conn) {
	var dialer net.Dialer
	server, err := dialer.DialContext(context.Background(), "tcp", p.target)
	if err != nil {
		_ = client.Close()
		return
	}
	var once sync.Once
	shut := func() {
		once.Do(func() {
			_ = client.Close()
			_ = server.Close()
		})
	}
	// Closing the listener does not close a connection already accepted, and a
	// stalled connection has no traffic to notice it with; this is what lets
	// close() return rather than wait for a peer that is being withheld from.
	go func() {
		<-p.closing
		shut()
	}()
	go func() {
		p.pipe(client, server, false)
		shut()
	}()
	p.pipe(server, client, true)
	shut()
}

func (p *stallingProxy) pipe(dst io.Writer, src io.Reader, honourArm bool) {
	buf := make([]byte, 32*1024)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			if honourArm && p.armed.Load() {
				p.held.Add(int64(n))
				select {
				case <-p.closing:
					return
				case <-p.released:
					p.armed.Store(false)
				}
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

func (p *stallingProxy) close() {
	if p.closed.Swap(true) {
		return
	}
	_ = p.ln.Close()
	close(p.closing)
}
