// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"innsegl.dev/innsegl/internal/ledger"
	"innsegl.dev/innsegl/internal/spire"
)

// `innsegl reap` — the TTL reaper as an operator-runnable command.
//
// IP §6.7: an agent that crashes without calling `retire_agent` leaves its
// SPIRE registration entry behind. The reaper deletes entries whose runs have
// outlived their identity lifetime and appends `run_expired` — distinct from
// `run_retired`, because retired means the agent finished and expired means it
// died.
//
// # One sweep per invocation
//
// This command sweeps once and exits. It does not loop, and it does not elect a
// leader: doc 05 §2 runs the single-active components under leader election,
// and providing that is the deployment's job, not this binary's — a Kubernetes
// Lease, a scheduled Job with a concurrency policy of Forbid, or whatever the
// deployment already uses for the sealer and the reconciler.
//
// Nothing here breaks if the deployment gets that wrong and two sweeps overlap.
// The append is deduplicated by an idempotency key derived from the run id, the
// ledger serializes appends, and deleting an entry that is already gone is a
// success with nothing deleted. Two concurrent reapers produce one `run_expired`
// per orphan and one deletion between them. See internal/spire/reaper.go.

// Exit statuses for `innsegl reap`, continuing cli.go's contract. The canary
// owns 3 and 4; these are the reaper's.
//
// The distinction is the one an operator acts on: "I swept and could not finish
// reaping an orphan" is a SPIRE or ledger problem to chase, while "I could not
// sweep at all" means the identities are entirely unmonitored and no orphan has
// been ruled out. Neither is a pass.
const (
	// exitReapIncomplete: the sweep ran and at least one orphan could not be
	// reaped. Its entry is still live and its expiry may be unrecorded.
	exitReapIncomplete = 5
	// exitReapInconclusive: the sweep could not run at all — bad
	// configuration, no credential, an unreachable SPIRE or ledger. Nothing
	// was examined, so it fails closed.
	exitReapInconclusive = 6
)

// Every flag falls back to an environment variable so a scheduled job can be
// configured entirely by environment and never put the ledger DSN — which
// carries a password — on a command line the process table can read.
const (
	envSPIREAddress  = "INNSEGL_SPIRE_ADDRESS"
	envTrustDomain   = "INNSEGL_TRUST_DOMAIN"
	envSPIREServerID = "INNSEGL_SPIRE_SERVER_ID"
	envWorkloadAPI   = "INNSEGL_WORKLOAD_API_ADDRESS"
	envLedgerDSN     = "INNSEGL_LEDGER_DSN"
	envReapGrace     = "INNSEGL_REAP_GRACE"
	envReapInterval  = "INNSEGL_REAP_INTERVAL"
	envSPIRETimeout  = "INNSEGL_SPIRE_TIMEOUT"
)

// reapOptions is the resolved command line.
type reapOptions struct {
	spireAddress string
	trustDomain  string
	serverID     string
	workloadAPI  string
	dsn          string
	grace        time.Duration
	timeout      time.Duration
}

// sweeper is the one thing this command needs of a reaper. It is an interface
// so that the flag handling, the exit statuses and the output can be tested
// without a SPIRE server and a Postgres; *spire.Reaper is the production
// implementation and SPI-003 is what proves it works.
type sweeper interface {
	Sweep(context.Context) (*spire.SweepReport, error)
}

// reapDeps are the seams the command's tests replace. Production wiring is the
// zero value.
type reapDeps struct {
	open func(context.Context, reapOptions) (sweeper, func(), error)
}

func (d reapDeps) opener() func(context.Context, reapOptions) (sweeper, func(), error) {
	if d.open != nil {
		return d.open
	}
	return openReaper
}

// reapCommand is the subcommand body wired into cli.go's dispatch table.
func reapCommand(args []string, stdout, stderr io.Writer) int {
	return runReapCommand(args, stdout, stderr, reapDeps{})
}

// runReapCommand is the standalone command: it stops on SIGINT or SIGTERM.
func runReapCommand(args []string, stdout, stderr io.Writer, deps reapDeps) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runReap(ctx, args, stdout, stderr, deps)
}

// runReap is the whole command, stopping when ctx ends. `serve -also reap`
// calls it with serve's own context (OPS-177): it waited on a
// context.Background() until 2026-10-10, so serve's stop waited for it until
// the runtime killed the container.
func runReap(ctx context.Context, args []string, stdout, stderr io.Writer, deps reapDeps) int {
	fs := flag.NewFlagSet("innsegl reap", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		spireAddress = fs.String("spire-address", os.Getenv(envSPIREAddress),
			"SPIRE server admin API, host:port ($"+envSPIREAddress+")")
		trustDomain = fs.String("trust-domain", os.Getenv(envTrustDomain),
			"SPIFFE trust domain name, e.g. innsegl.dev ($"+envTrustDomain+")")
		serverID = fs.String("spire-server-id", os.Getenv(envSPIREServerID),
			"SPIFFE ID the SPIRE server must present; empty means spiffe://{trust-domain}/spire/server ($"+envSPIREServerID+")")
		workloadAPI = fs.String("workload-api", envOr(envWorkloadAPI, spire.DefaultWorkloadAPIAddress),
			"Workload API socket this process fetches its own admin SVID from ($"+envWorkloadAPI+")")
		dsn = fs.String("dsn", os.Getenv(envLedgerDSN),
			"ledger connection string — prefer the environment variable ($"+envLedgerDSN+")")
		grace = fs.Duration("grace", envDuration(envReapGrace, spire.DefaultReapGrace),
			"how long a run may be silent past its TTL before it is called orphaned ($"+envReapGrace+")")
		timeout = fs.Duration("timeout", envDuration(envSPIRETimeout, spire.DefaultTimeout),
			"bound on one SPIRE admin RPC ($"+envSPIRETimeout+")")
		interval = fs.Duration("interval", envDuration(envReapInterval, 0),
			"sweep repeatedly, waiting this long between sweeps; 0 sweeps once and exits ($"+envReapInterval+")")
		asJSON   = fs.Bool("json", false, "write the report as JSON")
		quietRun = fs.Bool("quiet", false, "print nothing when the sweep reaped nothing; failures are always reported")
	)

	fs.Usage = func() {
		fprintf(stderr, "innsegl reap - delete identity entries orphaned past their TTL (IP §6.7)\n\n")
		fprintf(stderr, "Usage:\n  innsegl reap [flags]\n\n")
		fprintf(stderr, "Sweeps once and exits, unless -interval is set; then it sweeps until stopped.\n")
		fprintf(stderr, "Run it on a schedule OR with -interval, single-active either way; see doc 05 §2.\n")
		fprintf(stderr, "A run past its TTL that is still appending to the ledger is NOT reaped (#180).\n")
		fprintf(stderr, "The sweep covers the SPIRE entries AND the runs the ledger calls active with\n")
		fprintf(stderr, "no entry; the report's second line says what it did not look at (#289).\n\n")
		fprintf(stderr, "Exit status:\n")
		fprintf(stderr, "  %d  the sweep completed; every orphan found was reaped\n", exitOK)
		fprintf(stderr, "  %d  the command line was not understood\n", exitUsage)
		fprintf(stderr, "  %d  INCOMPLETE - an orphan could not be reaped; its entry is still live\n", exitReapIncomplete)
		fprintf(stderr, "  %d  INCONCLUSIVE - the sweep could not run; nothing was examined, so it fails closed\n", exitReapInconclusive)
		fprintf(stderr, "\nFlags:\n")
		fs.PrintDefaults()
	}

	redactCredentialDefaults(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		fprintf(stderr, "innsegl reap: unexpected argument %q\n", fs.Arg(0))
		fs.Usage()
		return exitUsage
	}

	missing := ""
	switch {
	case *spireAddress == "":
		missing = "-spire-address (or $" + envSPIREAddress + ")"
	case *trustDomain == "":
		missing = "-trust-domain (or $" + envTrustDomain + ")"
	case *dsn == "":
		missing = "-dsn (or $" + envLedgerDSN + ")"
	}
	if missing != "" {
		fprintf(stderr, "innsegl reap: %s is required\n", missing)
		return exitUsage
	}
	// A negative grace would reap entries before their TTL had elapsed. The
	// reaper refuses it too; refusing it here means the operator is told which
	// flag was wrong rather than being handed an internal error.
	if *grace < 0 {
		fprintf(stderr, "innsegl reap: -grace %s is negative; that reaps entries before their TTL has elapsed\n", *grace)
		return exitUsage
	}

	opts := reapOptions{
		spireAddress: *spireAddress,
		trustDomain:  *trustDomain,
		serverID:     *serverID,
		workloadAPI:  *workloadAPI,
		dsn:          *dsn,
		grace:        *grace,
		timeout:      *timeout,
	}

	reaper, closeAll, err := deps.opener()(ctx, opts)
	if err != nil {
		fprintf(stderr, "innsegl reap: %v\n", err)
		fprintf(stderr, "innsegl reap: INCONCLUSIVE - no entry was examined, so no orphan has been ruled out\n")
		return exitReapInconclusive
	}
	if closeAll != nil {
		defer closeAll()
	}

	// ONE SWEEP, AS A CLOSURE, because this command has two callers with
	// opposite needs. An operator at a terminal — and cron — wants a sweep and
	// an exit status. `serve -also reap` wants a component that keeps sweeping
	// for as long as the process lives.
	//
	// It ran as the second without being the second. Measured 2026-09-18: the
	// deployment set INNSEGL_MCP_ALSO=reap, the companion called this command
	// with no arguments, it swept once at 2026-09-16T20:22:37Z, returned 0, and
	// its goroutine ended. Nothing swept for the next 34 hours and about fifty
	// runs stood Active with their agents long gone — the exact condition IP
	// §6.7 exists to prevent, under a setting whose name says it is prevented.
	// `innsegl seal` had the loop all along (its -interval, its ticker); this
	// command never did, and nothing reconciled the two.
	//
	// A sweep in flight finishes before the command stops: it records expiries
	// in the ledger, so it runs on a context the stop does not cancel. Its
	// SPIRE calls are bounded by -timeout either way.
	sweepCtx := context.WithoutCancel(ctx)
	sweepOnce := func() int {
		report, err := reaper.Sweep(sweepCtx)
		if err != nil {
			fprintf(stderr, "innsegl reap: %v\n", err)
			fprintf(stderr, "innsegl reap: INCONCLUSIVE - no entry was examined, so no orphan has been ruled out\n")
			return exitReapInconclusive
		}
		// A nil report from a nil error would make the verdict depend on a nil
		// check somewhere further down. It fails closed here instead.
		if report == nil {
			fprintf(stderr, "innsegl reap: the sweep returned no report; nothing was examined\n")
			return exitReapInconclusive
		}

		complete := report.OK()
		out := stdout
		if !complete {
			out = stderr
		}
		switch {
		case *asJSON:
			writeReapJSON(out, stderr, report)
		case complete && *quietRun && len(report.Expired) == 0:
		default:
			fprintf(out, "%s", report.String())
		}

		if !complete {
			fprintf(stderr,
				"innsegl reap: INCOMPLETE - %d orphaned entr%s could not be reaped. "+
					"Their SPIRE entries are still live and their expiries may be unrecorded; "+
					"the next sweep retries them and cannot double-record (IP §6.7).\n",
				len(report.Failures), pluralEntries(len(report.Failures)))
			return exitReapIncomplete
		}
		return exitOK
	}

	if *interval <= 0 {
		return sweepOnce()
	}

	// REPEATING. INCOMPLETE does not stop the loop: it means a particular
	// orphan resisted, and the next sweep retries it and cannot double-record.
	// INCONCLUSIVE does stop it — the sweep could not run at all, so continuing
	// would be a process that reports nothing and reaps nothing, which is the
	// state this whole change exists to end. Returning lets the caller (the
	// orchestrator, or serve's companion watch) restart it.
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for {
		if code := sweepOnce(); code == exitReapInconclusive {
			return code
		}
		select {
		case <-ctx.Done():
			return exitOK
		case <-ticker.C:
		}
	}
}

func pluralEntries(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}

// reapReportJSON is the machine-readable report. It is a view rather than json
// tags on spire.SweepReport, because an `error` does not survive
// encoding/json — it marshals to `{}` — and a monitor that saw an empty object
// where a failure should be would read the sweep as clean.
type reapReportJSON struct {
	StartedAt string `json:"started_at"`
	// Examined is SPIRE entries in the agent subtree, and Considered is the
	// whole population — entries plus the runs the ledger calls active that
	// SPIRE holds no entry for (#289/RM-181). A monitor that alerts on
	// "expected active runs vs swept" compares against Considered; Examined
	// keeps the meaning it has always had so an existing one does not
	// silently change what it is measuring.
	Examined   int `json:"examined"`
	Unentried  int `json:"unentried"`
	Considered int `json:"considered"`
	// Outside is entries in the listing that are not in the agent subtree. It
	// is the machine-readable half of the report's "not looked at" line.
	Outside int `json:"outside"`
	// LedgerRunsRead is false when no run source was configured or its read
	// failed. Unentried is then 0 because the question was not asked, not
	// because the answer was none, and a monitor must not read it as a finding.
	LedgerRunsRead bool             `json:"ledger_runs_read"`
	Complete       bool             `json:"complete"`
	Expired        []reapExpiryJSON `json:"expired"`
	Live           []reapRunJSON    `json:"live"`
	Skipped        []reapNoteJSON   `json:"skipped,omitempty"`
	Failures       []reapNoteJSON   `json:"failures,omitempty"`
}

type reapExpiryJSON struct {
	RunID    string `json:"run_id"`
	SPIFFEID string `json:"spiffe_id"`
	EntryID  string `json:"entry_id"`
	Deadline string `json:"deadline"`
	EventID  string `json:"event_id,omitempty"`
	Recorded bool   `json:"recorded"`
	Deleted  bool   `json:"deleted"`
	// Unentried says the run came from the ledger and SPIRE held no entry for
	// it. `deleted` is then always false and that is not a failure: there was
	// nothing to delete, and the withdrawal on the chain is the whole action.
	Unentried bool `json:"unentried,omitempty"`
}

type reapRunJSON struct {
	RunID     string `json:"run_id"`
	SPIFFEID  string `json:"spiffe_id"`
	EntryID   string `json:"entry_id"`
	Deadline  string `json:"deadline"`
	Unentried bool   `json:"unentried,omitempty"`
	// LastActive is present when the run was spared by its own work rather
	// than by its TTL (#180). A monitor seeing a live entry whose deadline has
	// passed needs this field to tell "still working" from "reaper broken".
	LastActive string `json:"last_active,omitempty"`
}

type reapNoteJSON struct {
	EntryID  string `json:"entry_id"`
	SPIFFEID string `json:"spiffe_id,omitempty"`
	Reason   string `json:"reason"`
}

func reapReportView(report *spire.SweepReport) reapReportJSON {
	view := reapReportJSON{
		StartedAt:      report.StartedAt.UTC().Format(time.RFC3339),
		Examined:       report.Examined,
		Unentried:      report.Unentried,
		Considered:     report.Considered(),
		Outside:        report.Outside,
		LedgerRunsRead: report.LedgerRunsRead,
		Complete:       report.OK(),
		Expired:        []reapExpiryJSON{},
		Live:           []reapRunJSON{},
	}
	for _, e := range report.Expired {
		view.Expired = append(view.Expired, reapExpiryJSON{
			RunID:     e.Run.RunID,
			SPIFFEID:  e.Entry.SPIFFEID,
			EntryID:   e.Entry.ID,
			Deadline:  e.Deadline.UTC().Format(time.RFC3339),
			EventID:   e.EventID,
			Recorded:  e.Recorded,
			Deleted:   e.Deleted,
			Unentried: e.Unentried,
		})
	}
	for _, c := range report.Live {
		run := reapRunJSON{
			RunID:     c.Run.RunID,
			SPIFFEID:  c.Entry.SPIFFEID,
			EntryID:   c.Entry.ID,
			Deadline:  c.Deadline.UTC().Format(time.RFC3339),
			Unentried: c.Unentried,
		}
		if !c.LastActivity.IsZero() {
			run.LastActive = c.LastActivity.UTC().Format(time.RFC3339)
		}
		view.Live = append(view.Live, run)
	}
	for _, s := range report.Skipped {
		view.Skipped = append(view.Skipped, reapNoteJSON{
			EntryID: s.EntryID, SPIFFEID: s.SPIFFEID, Reason: s.Reason,
		})
	}
	for _, f := range report.Failures {
		reason := "unknown"
		if f.Err != nil {
			reason = f.Err.Error()
		}
		view.Failures = append(view.Failures, reapNoteJSON{
			EntryID: f.EntryID, SPIFFEID: f.SPIFFEID, Reason: reason,
		})
	}
	return view
}

// writeReapJSON emits the report for a scheduled job that feeds a monitor. A
// report that cannot be encoded is still a report that has to reach someone, so
// the error goes to stderr and the text form is printed rather than the verdict
// changing.
func writeReapJSON(out, stderr io.Writer, report *spire.SweepReport) {
	encoded, err := json.MarshalIndent(reapReportView(report), "", "  ")
	if err != nil {
		fprintf(stderr, "innsegl reap: the report could not be encoded as JSON: %v\n", err)
		fprintf(out, "%s", report.String())
		return
	}
	fprintf(out, "%s\n", encoded)
}

// openReaper is the production wiring: the process's own SVID from the Workload
// API, an admin client dialled with it, the ledger, and a reaper over both.
//
// The admin credential is not a file. IP §1 and doc 05 §1 make innsegl-core the
// holder of SPIRE admin, and "holding it" means being the container SPIRE
// attests — so the reaper fetches its identity through the Workload API like
// any other workload, and a process that cannot attest gets no credential and
// reaps nothing.
func openReaper(ctx context.Context, opts reapOptions) (sweeper, func(), error) {
	// The dial is shared with `reconcile`'s identity pass (#153/RM-096) rather
	// than written twice; see spiredial.go.
	client, unwind, err := dialSPIREAdmin(ctx, "the reaper",
		opts.spireAddress, opts.trustDomain, opts.serverID, opts.workloadAPI, opts.timeout)
	if err != nil {
		return nil, nil, err
	}

	// Open, never Migrate. The reaper is not the schema's owner and must not
	// create one: a reaper that quietly migrated an empty database would
	// happily record expiries into a chain nobody else is reading.
	store, err := ledger.Open(ctx, opts.dsn)
	if err != nil {
		unwind()
		return nil, nil, fmt.Errorf("open the ledger: %w", err)
	}
	unwindAll := func() {
		store.Close()
		unwind()
	}

	// The ledger's half of the sweep's POPULATION (#289/RM-181). The reaper's
	// population used to be the SPIRE entry list alone, so a run the ledger
	// called active with no entry was invisible to the sweep and could never be
	// expired whatever its state — measured as four active runs beside three
	// entries, with the reaper printing "3 live" every minute. The run source
	// is the ledger's own answer to "which runs are active", by
	// internal/ledger's one rule; the verdict over each of them is the
	// unchanged silence rule and the unchanged grace.
	runs, err := spire.NewLedgerRunSource(store)
	if err != nil {
		unwindAll()
		return nil, nil, err
	}

	reaper, err := spire.NewReaper(spire.ReaperConfig{
		Client: client,
		Ledger: store,
		Grace:  opts.grace,
		Runs:   runs,
		// GW-024: the gateway in this process, if there is one, records the
		// run's waiting tool calls first.
		BeforeExpiry: announceRunBeforeExpiry,
		// The same store, asked a second question: not "record this expiry"
		// but "is this run still working?" (#180). Without it the sweep judges
		// an entry by its age alone, which is what deleted two working agents'
		// identities on 2026-09-08 -- a subagent works for hours on one
		// registration and re-registers never. See internal/spire/silence.go.
		Activity: store,
	})
	if err != nil {
		unwindAll()
		return nil, nil, err
	}
	return reaper, unwindAll, nil
}
