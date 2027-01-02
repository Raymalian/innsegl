// SPDX-License-Identifier: Apache-2.0

package gateway

// record.go — #381 (RM-236), E16: pairs each observed tool_use (from the
// model's reply, keyed by tool_use id, on the agent's run — sse.go's own
// ToolUse, seen as its content_block_stop event arrives) with its
// tool_result, once the NEXT request of that agent carries it, and records
// ONE `tool_call` event per pair through the MCP's own observe_tool_call
// service, in process (internal/mcp/gatewayrecord.go), attaching
// workspace_tree_hash from the Snapshotter (snapshot.go) when its trigger
// fires for that request.
//
// # Witness, never a gate (ADR-0057)
//
// Nothing in this file may ever refuse or delay forwarding a request or a
// reply. ToolCallRecorder.OnToolUseContext runs on the same path that is
// streaming a reply's bytes to the caller (sse.go's own doc comment on
// ToolUseObserver: "a slow observer is a slow gateway"), and
// ToolCallRecordGuard.Check runs before Proxy.ServeHTTP forwards a request
// at all — so the one thing this file does synchronously on either path is
// bookkeeping in memory (claiming a pending tool_use, matching a result
// against it) plus, deliberately, taking the workspace snapshot itself:
// ADR-0060 decision 5 and ADR-0061 member 3 both fix that timing —
// "before that request was forwarded" — as part of what the snapshot
// MEANS, not as an implementation detail this file is free to move. What
// is never synchronous is the actual RECORDING: the call into
// mcp.RecordGatewayToolCall, which round-trips to Postgres and the body
// store, always runs on a goroutine of its own (sse.go's own advice: "A
// consumer that might block hands off to a channel or a goroutine of its
// own rather than doing the work here"). A recording failure is never
// returned to a caller of this package; it is handed to
// ToolCallRecorderConfig.OnRecordFailure and counted (FailedRecordings),
// which is this file's whole answer to "logged loudly and counted".
//
// # Only new turns
//
// Claude Code resends the whole conversation history on every request
// (facts.go's own doc comment), so the SAME tool_result reaches this
// gateway again on every later request of the same agent. This file tracks
// "already handled" with nothing more than the pending map itself: once a
// tool_use is claimed — paired with its result, or evicted — it is removed
// from pending, and a later request naming the same tool_use id again
// finds nothing pending for it and records nothing a second time. No
// separate "already recorded" set is needed or kept.
//
// # Bounded memory for pending tool_uses
//
// A harness-asserted run id and tool_use id are not authenticated
// (identity.go's own DefaultIdentityCacheSize gives the identical
// reasoning for its own cache), so the pending map is capped
// (DefaultMaxPendingToolCalls) and evicts the OLDEST entry, FIFO, to make
// room for a new one. An evicted entry is not silently dropped: it is
// recorded immediately, asynchronously, input-only, with that fact stated
// in the body it is recorded under (buildToolCallBody's own Note field,
// set whenever it is handed a nil result).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"innsegl.dev/innsegl/internal/commitpath"
	"innsegl.dev/innsegl/internal/mcp"
)

const (
	// DefaultMaxPendingToolCalls bounds ToolCallRecorder's own in-memory
	// table of tool_use blocks seen but not yet paired with a result — the
	// same reasoning identity.go's DefaultIdentityCacheSize gives its own
	// bounded cache, applied to a different table.
	DefaultMaxPendingToolCalls = 8192

	// recordTimeout bounds one asynchronous recording attempt (the call
	// into mcp.RecordGatewayToolCall): a round trip to Postgres and the
	// body store that must not run forever just because nothing is left to
	// forward it alongside any more.
	recordTimeout = 30 * time.Second
)

// ---------------------------------------------------------------------------
// The pending table: tool_use blocks seen, not yet paired with a result.
// ---------------------------------------------------------------------------

type pendingKey struct {
	runID     string
	toolUseID string
}

// pendingCall is what OnToolUseContext captured about one tool_use block,
// held until its result arrives or it is evicted.
type pendingCall struct {
	sessionID, threadID   string
	wireType              string
	namespace             string
	ambiguous             bool
	harness               string
	tool                  string
	input                 json.RawMessage
	truncated             bool
	observationIncomplete bool
	contextIncomplete     bool
	observationGap        string
	recorded              bool
	// resultBeforeCall: paired with a result kept from before the call was
	// observed (earlyresult.go, GW-026). Said in the recorded body.
	resultBeforeCall bool
	replayed         bool
	// unanswered is set by RecordUnanswered (unanswered.go) on the copy it
	// records: the call waited past the bound and no result was observed.
	unanswered bool
	observedAt time.Time
	// workingDirectory is the one the request carrying this call stated;
	// the commit path reads the commit's objects there (LookupPending).
	workingDirectory string
	// installation is the client installation whose request carried this
	// call (hosted shape); the commit path scopes lookups to it (#489).
	installation string
	// repo is the repository the client stated for the request (hosted
	// shape); a client's snapshot is looked up in its mirror (#467).
	repo string
	// journalEntry is the signed client-journal entry whose reply carried
	// this call, when it was imported (ADR-0068).
	journalEntry string
}

// claimedPair is one tool_use matched against the tool_result the next
// request of that run carried for it.
type claimedPair struct {
	toolUseID string
	call      pendingCall
	result    observedToolResult
}

// snapshotWitness is the seam *Snapshotter.Snapshot and
// *Snapshotter.SnapshotBaseline satisfy (snapshot.go), declared here rather
// than depending on that concrete type directly, so this package's own
// tests can exercise how ToolCallRecorder uses a snapshot's outcome without
// standing up a real git repository for every case. *Snapshotter implements
// this with no change of its own.
type snapshotWitness interface {
	Snapshot(ctx context.Context, workingDirectory string) SnapshotOutcome
	// SnapshotBaseline protects workingDirectory's own state at the moment
	// of the call under a ref keyed by runID -- #437 (RM-274), snapshot.go's
	// own doc comment on why this recorder needs it beside Snapshot.
	SnapshotBaseline(ctx context.Context, workingDirectory, runID string) SnapshotOutcome
}

var _ snapshotWitness = (*Snapshotter)(nil)

// ToolCallRecorderConfig configures a ToolCallRecorder.
type ToolCallRecorderConfig struct {
	CallStates *CallStateStore
	// IncompleteCalls retains deny-only incomplete observations across cache
	// eviction and restart. Production keeps it on the existing body volume.
	IncompleteCalls *IncompleteCallStore
	// Snapshots takes the per-request workspace witness (snapshot.go). Nil
	// means this recorder never attaches workspace_tree_hash — every
	// tool_call it records carries none, exactly as a snapshot failure
	// already leaves it (ADR-0061 member 3 is optional for precisely this
	// case). A production caller passes a *Snapshotter directly; it
	// satisfies this interface with no wrapping.
	//
	// LEAVE THIS FIELD UNSET rather than assigning a nil *Snapshotter to
	// it: an interface holding a typed nil pointer is not itself nil, and
	// snapshotIfTriggered's own nil check would then call Snapshot on a
	// nil receiver instead of skipping it. A caller building this from an
	// optional *Snapshotter variable sets the field only inside the `if
	// snapshotter != nil` branch that built it (cmd/innsegl/gateway.go's
	// own openIdentityStack does exactly this).
	Snapshots snapshotWitness
	// Trigger decides whether a request's tool results are worth
	// snapshotting (snapshot.go's own SnapshotTrigger). Required whenever
	// Snapshots is set; ignored otherwise.
	Trigger *SnapshotTrigger
	// MirrorSnapshots is a hosted core's source of workspace snapshots: the
	// one a client pushed to the mirror after each tool call (#467,
	// mirrorsnapshot.go). Nil on a single-host core, which snapshots the
	// working tree itself (Snapshots).
	MirrorSnapshots MirrorSnapshots
	// MirrorSnapshotWait bounds how long a recording waits for a client's
	// snapshot to arrive. Zero or less is DefaultMirrorSnapshotWait.
	MirrorSnapshotWait time.Duration
	// MaxPending bounds the pending table. Zero or less means
	// DefaultMaxPendingToolCalls.
	MaxPending int
	// MaxEarlyResults, MaxEarlyResultBytes and EarlyResultFor bound the
	// results kept for a call not yet observed (earlyresult.go, GW-026).
	// Zero or less means DefaultMaxEarlyResults, DefaultMaxEarlyResultBytes
	// and DefaultEarlyResultFor.
	MaxEarlyResults     int
	MaxEarlyResultBytes int
	EarlyResultFor      time.Duration
	// OnRecordFailure, when set, is called for every recording attempt
	// this recorder could not complete — an evicted pending tool_use
	// included. Nil means failures are only counted (FailedRecordings),
	// never reported anywhere; a production caller passes a function that
	// logs loudly (cmd/innsegl/gateway.go's own openIdentityStack does).
	OnRecordFailure func(error)

	// record is the seam this package's own tests replace, so they need
	// neither a real ledger nor a real body store to exercise the pairing,
	// eviction and snapshot-triggering logic above it. Unexported: a
	// caller outside this package always gets the real thing.
	record func(ctx context.Context, in mcp.GatewayToolCallInput) (mcp.GatewayToolCallOutput, error)
	// onRecorded, when set, is called once after each asynchronous
	// recording attempt this recorder fires finishes — success or
	// failure. It is a test seam for synchronizing on a goroutine this
	// package deliberately fires and forgets (this file's own doc
	// comment, "witness, never a gate"), the same shape
	// idempotency.go's own onEnteringWait already uses for the identical
	// reason. Nil on every production path.
	onRecorded func()
	// onBaselined, when set, is called once after each asynchronous
	// baseline-snapshot attempt this recorder fires finishes (#437,
	// RM-274) — success or failure. The same test-seam shape onRecorded
	// already gives the recording goroutine, for the SEPARATE goroutine
	// baselineIfNeeded fires. Nil on every production path.
	onBaselined func()
}

// ToolCallRecorder is #381's own witness: it holds tool_use blocks pending
// their result (OnToolUseContext, fed from Proxy.ToolUse) and pairs each
// one against a tool_result the next request of that run carries
// (HandleResults, fed from ToolCallRecordGuard.Check), recording one
// `tool_call` per NEW pair. Safe for concurrent use.
type ToolCallRecorder struct {
	// holdUnanswered is asked, per run, before RecordUnanswered records one
	// of its calls (unanswered.go, GW-023). Nil holds nothing. Guarded by mu.
	holdUnanswered func(ctx context.Context, runID string) (bool, error)

	// work counts the detached recordings and baseline snapshots still
	// running, for Drain. Guarded by workMu; idle is closed when it is 0.
	workMu sync.Mutex
	work   int
	idle   chan struct{}

	mu      sync.Mutex
	pending map[pendingKey]pendingCall
	order   []pendingKey // oldest first; kept in sync with pending's keys.
	max     int
	// early is the results kept for a call not yet observed (earlyresult.go).
	early *earlyResults
	// baselined holds every run id this recorder has already taken (or
	// started taking) a baseline snapshot for (#437, RM-274) -- checked and
	// set together, under mu, by claimBaseline, so the first tool_use this
	// recorder ever sees for a run is the only one that ever fires
	// SnapshotBaseline for it. Unbounded: a run is removed from pending once
	// its last tool_use is claimed, but baselined keeps every run id for
	// this recorder's whole process lifetime, the same way SnapshotTrigger's
	// own seen map already does for every tool_use id a run has fired
	// (snapshot.go's own doc comment on that map does not bound it either).
	baselined map[string]struct{}

	snapshots snapshotWitness

	mirrorSnaps MirrorSnapshots
	mirrorWait  time.Duration
	trigger     *SnapshotTrigger
	incomplete  *IncompleteCallStore
	states      *CallStateStore

	record      func(ctx context.Context, in mcp.GatewayToolCallInput) (mcp.GatewayToolCallOutput, error)
	onFailure   func(error)
	onRecorded  func()
	onBaselined func()

	failed atomic.Int64
}

// NewToolCallRecorder builds a ToolCallRecorder from cfg.
func NewToolCallRecorder(cfg ToolCallRecorderConfig) *ToolCallRecorder {
	maxPending := cfg.MaxPending
	if maxPending <= 0 {
		maxPending = DefaultMaxPendingToolCalls
	}
	record := cfg.record
	if record == nil {
		record = mcp.RecordGatewayToolCall
	}
	mirrorWait := cfg.MirrorSnapshotWait
	if mirrorWait <= 0 {
		mirrorWait = DefaultMirrorSnapshotWait
	}
	onFailure := cfg.OnRecordFailure
	if onFailure == nil {
		onFailure = func(error) {}
	}
	return &ToolCallRecorder{
		pending:     make(map[pendingKey]pendingCall),
		max:         maxPending,
		early:       newEarlyResults(cfg.MaxEarlyResults, cfg.MaxEarlyResultBytes, cfg.EarlyResultFor),
		baselined:   make(map[string]struct{}),
		snapshots:   cfg.Snapshots,
		mirrorSnaps: cfg.MirrorSnapshots,
		mirrorWait:  mirrorWait,
		trigger:     cfg.Trigger,
		incomplete:  cfg.IncompleteCalls,
		states:      cfg.CallStates,
		record:      record,
		onFailure:   onFailure,
		onRecorded:  cfg.onRecorded,
		onBaselined: cfg.onBaselined,
	}
}

// PendingCount reports how many tool_use blocks are currently held pending
// a result. Exported for a caller's own observability; this package makes
// no claim about it beyond what it counts.
func (r *ToolCallRecorder) PendingCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.pending)
}

// FailedRecordings is how many recording attempts — an ordinary pair or an
// evicted, input-only one — this recorder could not complete, over its
// whole lifetime. The "counted" half of this issue's "logged loudly and
// counted" requirement; OnRecordFailure is the "logged loudly" half.
func (r *ToolCallRecorder) FailedRecordings() int64 { return r.failed.Load() }

// ---------------------------------------------------------------------------
// The response side: ToolUseObserver / ContextToolUseObserver.
// ---------------------------------------------------------------------------

var (
	_ ToolUseObserver        = (*ToolCallRecorder)(nil)
	_ ContextToolUseObserver = (*ToolCallRecorder)(nil)
)

// OnToolUse implements the plain ToolUseObserver interface. Without a
// request context there is no run id to key a pending entry on, so this
// does nothing — proxy.go's boundToolUseObserver always prefers
// OnToolUseContext when the observer implements it, which every production
// wiring of this recorder does (see CombineToolUseObservers).
func (r *ToolCallRecorder) OnToolUse(ToolUse) {}

// OnToolUseContext implements ContextToolUseObserver: every tool_use block
// a reply streams, spawn tool_use blocks included — ADR-0057 records every
// tool call, and SpawnRecorder recording its own thing off the same block
// is not a reason for this recorder to skip it — is held pending its
// result, keyed by (run id, tool_use id).
//
// It is also the one place #437 (RM-274)'s own baseline fires from: the
// FIRST tool_use this recorder ever sees for a run is observed here,
// before the harness that will actually run it has even received the
// model's reply in full (sse.go's own streaming path) — the one point in
// this whole pipeline where a tool has been decided but has not yet run.
// baselineIfNeeded fires at most once per run; every later tool_use for the
// same run is a no-op there.
func (r *ToolCallRecorder) OnToolUseContext(ctx context.Context, t ToolUse) {
	if t.ID == "" {
		// Nothing to key a later result on. Observed, per sse.go's own
		// contract, only when a harness sends no id at all — never for an
		// ordinary tool_use, which always carries one.
		return
	}
	runID, ok := RunIDFromContext(ctx)
	if !ok || runID == "" {
		return
	}
	if r.incomplete != nil {
		seen, err := r.incomplete.Contains(runID, t.ID)
		if err == nil && seen {
			if r.states == nil {
				return
			}
			t.Input = nil
			t.ObservationIncomplete = true
		}
		if err == nil && t.ObservationIncomplete {
			err = r.incomplete.Remember(runID, t.ID)
		}
		if err != nil {
			// An unreadable history cannot establish a fresh executable
			// observation. Retain an input-free gap and report the failure.
			r.failed.Add(1)
			r.onFailure(fmt.Errorf("incomplete observation history: %w", err))
			t.Input = nil
			t.ObservationIncomplete = true
			t.ObservationGap = "the prior observation history could not be checked; recorded with input unknown"
		}
	}
	var workingDirectory, repo string
	if facts, ok := RequestFactsFromContext(ctx); ok {
		workingDirectory = facts.WorkingDirectory
		repo = facts.Stated.Repo
	}
	//nolint:contextcheck // deliberate: baselineIfNeeded's own eventual SnapshotBaseline call (on
	// a new run) uses a detached, bounded context of its own rather than ctx -- see
	// takeBaselineAsync's own doc comment for why a request/reply's context must never be allowed
	// to cut a witness already under way short, the same reasoning recordAsync's own doc comment
	// gives for addPending's identical shape just below.
	r.baselineIfNeeded(runID, workingDirectory)
	installation, _ := InstallationFromContext(ctx)
	journalEntry, _ := JournalEntryFromContext(ctx)
	id, _ := IdentificationFromContext(ctx)
	thread, _ := CodexThreadFromContext(ctx)
	r.addPending(ctx, runID, workingDirectory, repo, installation, journalEntry, id.Harness, t, thread)
}

// addPending records t as pending, evicting and recording the oldest
// pending entry (input-only) first if the table is already at its cap.
func (r *ToolCallRecorder) addPending(ctx context.Context, runID, workingDirectory, repo, installation, journalEntry, harness string, t ToolUse, thread CodexThreadIdentity) {
	key := pendingKey{runID: runID, toolUseID: t.ID}
	call := pendingCall{
		harness:   harness,
		sessionID: thread.SessionID, threadID: thread.ThreadID,
		namespace:             t.Namespace,
		wireType:              t.WireType,
		tool:                  t.Name,
		input:                 append(json.RawMessage(nil), t.Input...),
		truncated:             t.Truncated,
		observationIncomplete: t.ObservationIncomplete,
		contextIncomplete:     t.ContextIncomplete,
		observationGap:        t.ObservationGap,
		observedAt:            time.Now(),
		replayed:              IsReplay(ctx) || journalEntry != "",

		workingDirectory: workingDirectory,
		installation:     installation,
		repo:             repo,
		journalEntry:     journalEntry,
	}

	var evictedKey pendingKey
	var evictedCall pendingCall
	evicted := false
	recordIncomplete := false
	retryRecording := false

	r.mu.Lock()
	previous, previouslyObserved := r.pending[key]
	if !previouslyObserved && r.states != nil {
		stored, err := r.states.load(runID, t.ID)
		if err != nil {
			call.input = nil
			call.observationIncomplete = true
			call.observationGap = "the prior observation history could not be checked; recorded with input unknown"
			noteReplayProblem(ctx, call.observationGap)
		} else if stored != nil {
			previous, previouslyObserved = stored.pending(), true
			retryRecording = (stored.Record != nil || stored.Call.ObservationIncomplete) && !stored.Recorded
		}
	}
	for otherKey, other := range r.pending {
		if otherKey.toolUseID == key.toolUseID && (otherKey.runID != key.runID || other.ambiguous) {
			other.ambiguous = true
			r.pending[otherKey] = other
			call.ambiguous = true
		}
	}
	if _, exists := r.pending[key]; !exists {
		if r.max > 0 && len(r.order) >= r.max && len(r.order) > 0 {
			evictedKey = r.order[0]
			r.order = r.order[1:]
			if c, ok := r.pending[evictedKey]; ok {
				evictedCall, evicted = c, true
			}
			delete(r.pending, evictedKey)
		}
		r.order = append(r.order, key)
	}
	if previouslyObserved {
		// Keep the first observation's lifetime and evidence. A replay with
		// different provenance or content cannot authorize either command.
		// Historical-context warnings are retained from that first observation;
		// changing a warning alone does not change the current command.
		conflict := previous.sessionID != call.sessionID || previous.threadID != call.threadID || previous.harness != call.harness || previous.namespace != call.namespace || previous.wireType != call.wireType ||
			previous.tool != call.tool || !bytes.Equal(previous.input, call.input) ||
			previous.truncated != call.truncated || previous.observationIncomplete != call.observationIncomplete || previous.workingDirectory != call.workingDirectory ||
			previous.installation != call.installation || previous.repo != call.repo
		previous.ambiguous = previous.ambiguous || call.ambiguous || conflict
		call = previous
	} else if call.observationIncomplete {
		// The id and tool name are known, but the stream ended before the
		// complete item. Persist an input-only gap now and keep a bounded
		// tombstone so a later result cannot authorize a partial command.
		call.recorded = true
		recordIncomplete = true
	}
	if r.states != nil {
		if err := r.states.save(stateFromPending(runID, t.ID, call)); err != nil {
			call.input = nil
			call.observationIncomplete = true
			call.recorded = true
			recordIncomplete = true
			call.observationGap = "the current observation could not be persisted; recorded with input unknown"
			noteReplayProblem(ctx, call.observationGap)
		}
	}
	r.pending[key] = call
	// GW-026: a call from the client journal may follow its own result. One
	// relayed live never does, so only a journaled call takes a kept result.
	var early *observedToolResult
	if call.journalEntry != "" && !previouslyObserved && !call.recorded {
		if res, kept := r.early.take(key, time.Now()); kept {
			delete(r.pending, key)
			r.order = removePendingKey(r.order, key)
			call.resultBeforeCall = true
			early = &res
		}
	}
	r.mu.Unlock()

	if early != nil {
		r.scheduleRecord(ctx, runID, t.ID, call, early, "", false)
	}
	if evicted && !evictedCall.recorded {
		r.scheduleRecord(ctx, evictedKey.runID, evictedKey.toolUseID, evictedCall, nil, "", false)
	}
	if recordIncomplete || retryRecording {
		r.scheduleRecord(ctx, runID, t.ID, call, nil, "", false)
	}
}

// ---------------------------------------------------------------------------
// The baseline: #437 (RM-274).
// ---------------------------------------------------------------------------

// baselineIfNeeded fires SnapshotBaseline, asynchronously, the FIRST time
// this recorder ever sees a tool_use for runID — see OnToolUseContext's own
// doc comment for why that call site is the one point this needs to be.
// A nil Snapshots (snapshot.go's own "LEAVE THIS FIELD UNSET" rule, read by
// NewToolCallRecorder unchanged) means no baseline is ever attempted,
// exactly as it already means no per-step snapshot is.
func (r *ToolCallRecorder) baselineIfNeeded(runID, workingDirectory string) {
	if r.snapshots == nil || workingDirectory == "" {
		// No directory to snapshot yet: claim nothing, so a later request
		// or tool_use for the same run that does carry one still can.
		return
	}
	if !r.claimBaseline(runID) {
		return
	}
	r.detach(func() { r.takeBaselineAsync(runID, workingDirectory) })
}

// claimBaseline reports whether runID has never been claimed before, and
// marks it claimed either way — the same "check and set together, under
// one lock" shape addPending's own pending-table insert already uses, so
// two tool_use blocks for the same brand-new run arriving close together
// can never both fire SnapshotBaseline.
func (r *ToolCallRecorder) claimBaseline(runID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, already := r.baselined[runID]; already {
		return false
	}
	r.baselined[runID] = struct{}{}
	return true
}

// takeBaselineAsync runs SnapshotBaseline under a detached, bounded context
// — never ctx, the in-flight reply's own context that OnToolUseContext was
// called with and that is cancelled once streaming ends (recordAsync's own
// doc comment gives the identical reasoning for the identical reason: a
// cancelled request must never cut short a witness already under way). A
// failure is reported through onFailure, the same "logged loudly" channel
// snapshotIfTriggered's own per-step snapshot failure already uses — never
// counted in FailedRecordings, which is specifically about a RECORDING
// attempt (a call into r.record), and a baseline snapshot is never that.
func (r *ToolCallRecorder) takeBaselineAsync(runID, workingDirectory string) {
	ctx, cancel := context.WithTimeout(context.Background(), recordTimeout)
	defer cancel()
	outcome := r.snapshots.SnapshotBaseline(ctx, workingDirectory, runID)
	if !outcome.Snapshotted() {
		r.onFailure(fmt.Errorf(
			"gateway: baseline workspace snapshot for run %q: %s", runID, outcome.Reason))
	}
	if r.onBaselined != nil {
		r.onBaselined()
	}
}

// ---------------------------------------------------------------------------
// The request side: HandleResults, fed from ToolCallRecordGuard.Check.
// ---------------------------------------------------------------------------

// HandleResults claims every result in results this recorder still has a
// pending tool_use for, takes ONE workspace snapshot for the whole request
// if facts' trigger fires, and records each claimed pair asynchronously,
// carrying that one snapshot's hash. Never blocks the request it was
// called for beyond the snapshot capture itself (this file's own doc
// comment, "witness, never a gate").
func (r *ToolCallRecorder) HandleResults(ctx context.Context, runID string, facts RequestFacts, results []observedToolResult) {
	pairs := r.claimPending(ctx, runID, results)
	if len(pairs) == 0 {
		return
	}

	treeHash, snapshotError := r.snapshotIfTriggered(ctx, runID, facts)

	for _, p := range pairs {
		result := p.result
		r.scheduleRecord(ctx, runID, p.toolUseID, p.call, &result, treeHash, snapshotError)
	}
}

// claimPending removes and returns the pending entry for every result that
// has one, keeping order in sync with pending so a later eviction still
// evicts the genuinely oldest entry still waiting.
func (r *ToolCallRecorder) claimPending(ctx context.Context, runID string, results []observedToolResult) []claimedPair {
	r.mu.Lock()
	defer r.mu.Unlock()

	var claimed []claimedPair
	for _, res := range results {
		key := pendingKey{runID: runID, toolUseID: res.ToolUseID}
		call, found := r.pending[key]
		if !found && r.states != nil {
			state, err := r.states.load(runID, res.ToolUseID)
			switch {
			case err != nil:
				noteReplayRecordingFailure(ctx)
			case state != nil:
				call, found = state.pending(), true
			default:
				// No call of this id was ever observed on this run: the
				// result is here first. Kept for a call the client journal
				// may still deliver (earlyresult.go, GW-026).
				r.early.remember(key, res, time.Now())
			}
		}
		if !found {
			// Either never observed by this recorder at all, or already
			// claimed or evicted on an earlier request carrying the same
			// resent history — "only new turns" (this file's own doc
			// comment). There is no tool name to record this result
			// under, so it is not recorded on its own (ADR-0021 requires
			// one, and guessing one would misattribute the call).
			continue
		}
		// An incomplete call is already represented by its input-free
		// tombstone. Keep that bounded tombstone through late results and
		// resent history: deleting it would let a later replay replace the
		// known gap with a signable call and append a second event.
		if call.recorded {
			continue
		}
		delete(r.pending, key)
		r.order = removePendingKey(r.order, key)
		claimed = append(claimed, claimedPair{toolUseID: res.ToolUseID, call: call, result: res})
	}
	return claimed
}

func removePendingKey(order []pendingKey, key pendingKey) []pendingKey {
	for i, k := range order {
		if k == key {
			return append(order[:i], order[i+1:]...)
		}
	}
	return order
}

// snapshotIfTriggered takes ONE workspace snapshot for this request when
// this recorder has a Snapshotter and Trigger configured and Trigger.Fire
// reports a new tool result — synchronously, per ADR-0060 decision 5 and
// ADR-0061 member 3's own timing ("before that request was forwarded"; see
// this file's own package doc comment for why that is deliberate and not
// moved onto a goroutine like the recording itself. A snapshot failure —
// or no Snapshotter at all — answers "", which every caller here already
// reads as "record without a tree hash", never as a reason to refuse.
func (r *ToolCallRecorder) snapshotIfTriggered(ctx context.Context, runID string, facts RequestFacts) (string, bool) {
	if r.snapshots == nil || r.trigger == nil {
		return "", false
	}
	if !r.trigger.Fire(runID, facts) {
		return "", false
	}
	outcome := r.snapshots.Snapshot(ctx, facts.WorkingDirectory)
	if !outcome.Snapshotted() {
		r.onFailure(fmt.Errorf(
			"gateway: workspace snapshot for run %q: %s", runID, outcome.Reason))
		return "", true
	}
	return outcome.TreeHash, false
}

// ---------------------------------------------------------------------------
// Recording, detached from live forwarding.
// ---------------------------------------------------------------------------

// recordAsync builds the body for one tool_use — paired with result when
// result is non-nil, input-only otherwise (an eviction) — and calls
// r.record under a bounded, detached context: never the request's own
// context, which may already be gone by the time a Postgres round trip
// finishes. A failure is handed off to onFailure and counted; it is never
// returned to anything, because there is nothing left in this call chain
// to return it to.
//
//nolint:contextcheck // recordAsync deliberately detaches into its own bounded context so a disconnected peer cannot cancel a durable write.
func (r *ToolCallRecorder) scheduleRecord(ctx context.Context, runID, toolUseID string, call pendingCall, result *observedToolResult, treeHash string, snapshotError bool) {
	if IsReplay(ctx) {
		// An importer must retain its signed source until triggered writes
		// finish. The live relay still records off the forwarding path.
		if err := r.recordAsync(runID, toolUseID, call, result, treeHash, snapshotError); err != nil {
			noteReplayRecordingFailure(ctx)
		}
		return
	}
	r.detach(func() {
		// recordAsync already counts and reports failures on the live path.
		if err := r.recordAsync(runID, toolUseID, call, result, treeHash, snapshotError); err != nil {
			return
		}
	})
}

// detach runs f off the forwarding path, as a recording always is, and
// counts it until it returns, so a closing gateway can wait for it (Drain).
func (r *ToolCallRecorder) detach(f func()) {
	r.workMu.Lock()
	if r.work == 0 {
		r.idle = make(chan struct{})
	}
	r.work++
	r.workMu.Unlock()
	go func() {
		defer func() {
			r.workMu.Lock()
			r.work--
			if r.work == 0 {
				close(r.idle)
			}
			r.workMu.Unlock()
		}()
		f()
	}()
}

// Drain waits until every recording and baseline snapshot this recorder
// started has finished, or ctx is done. A gateway calls it as it closes,
// after it stopped taking requests and before it closes what a recording
// writes to.
//
// MEASURED in CI on 2026-12-19 and 2026-12-20 (#775): nothing waited, so a
// gateway that had stopped still had a recording writing its run's folder.
// Each is bounded by recordTimeout, so Drain with no deadline still ends.
func (r *ToolCallRecorder) Drain(ctx context.Context) error {
	for {
		r.workMu.Lock()
		idle, running := r.idle, r.work
		r.workMu.Unlock()
		if running == 0 {
			return nil
		}
		select {
		case <-idle:
		case <-ctx.Done():
			return fmt.Errorf("gateway: %d recordings were still running: %w", running, ctx.Err())
		}
	}
}

func (r *ToolCallRecorder) recordAsync(runID, toolUseID string, call pendingCall, result *observedToolResult, treeHash string, snapshotError bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), recordTimeout)
	defer cancel()

	err := r.recordDurable(ctx, runID, toolUseID, call, result, treeHash, snapshotError)
	if err != nil {
		r.failed.Add(1)
		r.onFailure(fmt.Errorf(
			"gateway: recording tool_call for run %q tool_use %q: %w", runID, toolUseID, err))
	}
	if r.onRecorded != nil {
		r.onRecorded()
	}
	return err
}

func (r *ToolCallRecorder) recordDurable(ctx context.Context, runID, toolUseID string, call pendingCall, result *observedToolResult, treeHash string, snapshotError bool) error {
	state := stateFromPending(runID, toolUseID, call)
	if r.states != nil {
		prior, err := r.states.load(runID, toolUseID)
		if err != nil {
			return err
		}
		if prior != nil && prior.Record != nil {
			state = *prior
			if state.Recorded {
				return nil
			}
		}
	}
	if state.Record == nil {
		if treeHash == "" && result != nil {
			// A hosted core's snapshot is the client's (mirrorsnapshot.go).
			var mirrorError bool
			treeHash, mirrorError = r.mirrorTree(ctx, toolUseID, call)
			snapshotError = snapshotError || mirrorError
		}
		body := buildToolCallBody(toolUseID, call, result, snapshotError)
		state.Record = &mcp.GatewayToolCallInput{
			RunID: runID, Tool: call.tool, Body: body, WorkspaceTreeHash: treeHash,
		}
		if r.states != nil {
			if err := r.states.save(state); err != nil {
				return err
			}
			// A concurrent retry may have stored the canonical payload first.
			stored, err := r.states.load(runID, toolUseID)
			if err != nil {
				return err
			}
			if stored == nil {
				return fmt.Errorf("persisted call observation disappeared before recording")
			}
			state = *stored
		}
	}
	if _, err := r.record(ctx, *state.Record); err != nil {
		return err
	}
	if r.states != nil {
		state.Recorded = true
		return r.states.save(state)
	}
	return nil
}

// gatewayToolCallBody is what buildToolCallBody assembles: tool name,
// input, result, is_error and truncation markers — the shape this issue's
// own body is, stored under observe_tool_call's own body store and digest
// unchanged (internal/mcp/gatewayrecord.go).
type gatewayToolCallBody struct {
	Tool string `json:"tool"`
	// ToolUseID is the SAME id the model API, the harness's own hooks, and
	// this call's OTLP telemetry (if the harness exports any, witness.go)
	// all carry for it — #392 (RM-247), E18: the join key the reconciler's
	// telemetry cross-check (internal/reconciler/witness.go) uses to match
	// this gateway-observed tool_call against the harness's own
	// claude_code.tool_result log record for the SAME call. This is a body
	// field, not an event field: doc 02's schema is unchanged (the body
	// store is free JSON, per record.go's own package doc comment) and no
	// protected string moves.
	ToolUseID             string          `json:"tool_use_id"`
	Input                 json.RawMessage `json:"input,omitempty"`
	InputTruncated        bool            `json:"input_truncated,omitempty"`
	ObservationIncomplete bool            `json:"observation_incomplete,omitempty"`
	ContextIncomplete     bool            `json:"context_incomplete,omitempty"`
	ResultObserved        bool            `json:"result_observed"`
	Result                json.RawMessage `json:"result,omitempty"`
	IsError               bool            `json:"is_error,omitempty"`
	ErrorSignal           string          `json:"error_signal,omitempty"`
	ResultTruncated       bool            `json:"result_truncated,omitempty"`
	SnapshotError         bool            `json:"snapshot_error,omitempty"`
	Note                  string          `json:"note,omitempty"`
	// JournalEntry is the hash of the signed client-journal entry whose
	// reply carried this tool_use, when the exchange was imported from a
	// client's journal (ADR-0068): the chain commits to the signed entry
	// through this body's digest. A body field, not an event field: doc 02
	// is unchanged.
	JournalEntry string `json:"journal_entry,omitempty"`
}

// buildToolCallBody assembles one tool_call's recorded body. result is nil
// exactly when call was evicted before its result was observed — never
// when a result was observed and happened to be empty, which
// observedToolResult.Content already represents as an empty
// json.RawMessage rather than a nil result. toolUseID is carried into the
// body unchanged (gatewayToolCallBody.ToolUseID's own doc comment) — it is
// always non-empty here, because both callers (recordAsync, for a paired
// or an evicted call alike) key their own table on it.
func buildToolCallBody(toolUseID string, call pendingCall, result *observedToolResult, snapshotError ...bool) []byte {
	b := gatewayToolCallBody{
		Tool:                  call.tool,
		ToolUseID:             toolUseID,
		Input:                 call.input,
		InputTruncated:        call.truncated,
		ObservationIncomplete: call.observationIncomplete,
		ContextIncomplete:     call.contextIncomplete,
		JournalEntry:          call.journalEntry,
	}
	if len(snapshotError) > 0 {
		b.SnapshotError = snapshotError[0]
	}
	if result != nil {
		b.ResultObserved = true
		b.Result = result.Content
		b.IsError = result.IsError
		b.ErrorSignal = result.ErrorSignal
		b.ResultTruncated = result.Truncated
		if call.resultBeforeCall {
			b.Note = resultBeforeCallNote
		}
	} else {
		switch {
		case call.observationIncomplete:
			b.Note = "the Responses stream ended before the complete call was observed; recorded with input unknown"
			if call.observationGap != "" {
				b.Note = call.observationGap
			}
		case call.unanswered:
			b.Note = "no result for this tool_use was observed after the gateway relayed it at " +
				call.observedAt.UTC().Format(time.RFC3339) + "; recorded input-only"
		default:
			b.Note = "this tool_use was evicted from the gateway's bounded pending set " +
				"before its result was observed; recorded input-only"
		}
	}
	if call.contextIncomplete {
		b.Note = call.observationGap
	}
	out, err := json.Marshal(b)
	if err != nil {
		// gatewayToolCallBody holds only raw JSON, strings and bools, none
		// of which json.Marshal can fail to encode; this is defensive
		// rather than reachable, and still names the tool and the problem
		// rather than losing the record entirely.
		return []byte(fmt.Sprintf(
			`{"tool":%q,"note":"the recorded body could not be encoded: %s"}`,
			call.tool, err.Error()))
	}
	return out
}

// ---------------------------------------------------------------------------
// The request-side Guard: extracts tool_result content and is_error (never
// captured by RequestFacts, which the identity guard already reads for its
// own narrower purpose — Brief, FirstAssistant, WorkingDirectory,
// ToolResultIDs) and hands every one found to HandleResults. Never
// refuses: whatever it does or does not find, the request is forwarded
// unchanged either way.
// ---------------------------------------------------------------------------

// ToolCallRecordGuard is #381's own Guard, passed to guard.go's Guards as
// one of its witnesses so it can read the run id and RequestFacts an
// earlier IdentityGuard.Check already attached to the request's context
// (identity.go, facts.go) -- Guards places every witness after the
// identity guard for exactly that reason.
type ToolCallRecordGuard struct {
	recorder *ToolCallRecorder
}

// NewToolCallRecordGuard returns a Guard that feeds recorder from every
// request carrying a resolved run id.
func NewToolCallRecordGuard(recorder *ToolCallRecorder) *ToolCallRecordGuard {
	return &ToolCallRecordGuard{recorder: recorder}
}

var _ Guard = (*ToolCallRecordGuard)(nil)

// Check implements Guard. It never returns a *Refusal.
func (g *ToolCallRecordGuard) Check(r *http.Request) (*http.Request, *Refusal) {
	if g.recorder == nil {
		return nil, nil
	}
	runID, ok := RunIDFromContext(r.Context())
	if !ok || runID == "" {
		// No earlier guard resolved an identity for this request (no
		// identity guard configured at all, or one that refused it before
		// this guard could ever run) — nothing to pair a result against.
		return nil, nil
	}

	facts, _ := RequestFactsFromContext(r.Context())
	// The run's baseline starts here, on its first request, before the
	// model has answered: started on the first tool_use instead, it raced
	// the harness, which runs a tool while the reply is still streaming
	// (#437).
	//nolint:contextcheck // deliberate: the baseline uses its own detached, bounded context
	// (takeBaselineAsync), so a finished request never cuts a snapshot short.
	g.recorder.baselineIfNeeded(runID, facts.WorkingDirectory)

	results := extractToolResults(r)
	if len(results) == 0 {
		return r, nil
	}

	g.recorder.HandleResults(r.Context(), runID, facts, results)
	return r, nil
}

// ---------------------------------------------------------------------------
// Composing this ToolUseObserver with an earlier one.
//
// A second Guard (this file's ToolCallRecordGuard, messages.go's
// MessageRecorder) needs no composing helper of its own any more: guard.go's
// own Guards function takes every witness directly, as its own variadic
// witnesses parameter, so a caller with several just passes all of them —
// see that function's own doc comment for why a second, hand-maintained
// guard list built OUTSIDE of it (this package used to ship ChainGuards for
// exactly that, composing the identity guard and RM-236's own witness
// together before handing the result to Guards' single identity slot) is
// the one thing never allowed to exist here again.
//
// Proxy.ToolUse (proxy.go) is a DIFFERENT shape: one field, not a slice, so
// there is nowhere to hand it more than one ToolUseObserver directly.
// CombineToolUseObservers below is what stays needed for exactly that
// reason — SpawnRecorder and ToolCallRecorder both want that single slot —
// and it composes observers, never guards, so it is not the pattern
// Guards' witnesses parameter just closed.
// ---------------------------------------------------------------------------

// CombineToolUseObservers composes several ToolUseObservers into one that
// notifies each in order — the seam that lets a caller share Proxy's own
// single ToolUse field (proxy.go) between more than one observer. A nil
// observer among observers is skipped, so a caller building this from
// optional pieces need not filter first; nil altogether returns nil, so a
// caller with nothing to observe need not special-case that either.
func CombineToolUseObservers(observers ...ToolUseObserver) ToolUseObserver {
	kept := make([]ToolUseObserver, 0, len(observers))
	for _, o := range observers {
		if o != nil {
			kept = append(kept, o)
		}
	}
	if len(kept) == 0 {
		return nil
	}
	return combinedToolUseObserver(kept)
}

type combinedToolUseObserver []ToolUseObserver

var (
	_ ToolUseObserver        = combinedToolUseObserver(nil)
	_ ContextToolUseObserver = combinedToolUseObserver(nil)
)

// OnToolUse implements the plain ToolUseObserver interface, for a caller
// that never had a request context to give (see sse.go's own
// boundToolUseObserver — production always prefers OnToolUseContext when
// it is available, which it is here).
func (c combinedToolUseObserver) OnToolUse(t ToolUse) {
	for _, o := range c {
		o.OnToolUse(t)
	}
}

// OnToolUseContext implements ContextToolUseObserver: each of c's own
// observers is called through boundToolUseObserver (proxy.go), so an
// observer that itself implements ContextToolUseObserver (SpawnRecorder,
// ToolCallRecorder) is handed ctx, and one that does not is called through
// its own plain OnToolUse exactly as before.
func (c combinedToolUseObserver) OnToolUseContext(ctx context.Context, t ToolUse) {
	for _, o := range c {
		boundToolUseObserver(ctx, o).OnToolUse(t)
	}
}

// OnResponsesWebSocketMessage forwards complete Codex request messages only
// to observers that explicitly consume them. Other tool-use observers retain
// their existing interface and receive no additional request payloads.
func (c combinedToolUseObserver) OnResponsesWebSocketMessage(ctx context.Context, payload []byte) {
	for _, observer := range c {
		if results, ok := observer.(ResponsesWebSocketMessageObserver); ok {
			results.OnResponsesWebSocketMessage(ctx, payload)
		}
	}
}

var _ ResponsesWebSocketMessageObserver = combinedToolUseObserver(nil)

// OnResponsesWebSocketMessage pairs tool outputs sent in Codex's
// response.create input with calls observed from the provider's response
// events. Workspace and repository facts come from the guarded session
// statement on the upgrade request; user text from this event is used only
// when present and never substitutes for that statement.
func (r *ToolCallRecorder) OnResponsesWebSocketMessage(ctx context.Context, payload []byte) {
	id, ok := IdentificationFromContext(ctx)
	if !ok || id.Harness != "codex" {
		return
	}
	runID, ok := RunIDFromContext(ctx)
	if !ok || runID == "" {
		return
	}
	facts, ok := RequestFactsFromContext(ctx)
	if !ok {
		return
	}
	results := (responsesFormat{}).results(payload)
	if len(results) == 0 {
		return
	}
	messageFacts := (responsesFormat{}).facts(payload)
	messageFacts.Stated = facts.Stated
	messageFacts.WorkingDirectory = facts.WorkingDirectory
	if messageFacts.Brief == "" {
		messageFacts.Brief = facts.Brief
	}
	r.HandleResults(ctx, runID, messageFacts, results)
}

// ---------------------------------------------------------------------------
// Reading a request's own tool_result blocks — content and is_error, never
// captured by RequestFacts.ToolResultIDs (facts.go), which exists only to
// name WHICH tool_use ids a request carries a result for, not what those
// results say. This reads the body the identical bounded, restore-after
// way facts.go's own ExtractRequestFacts does, independently: this file
// does not import facts.go's own unexported helpers, and reads the body a
// second time rather than widen RequestFacts for one caller's own need.
// ---------------------------------------------------------------------------

const (
	// maxToolCallRecordBodyBytes bounds how much of one request's body
	// this extractor ever reads looking for tool_result blocks — the same
	// bound facts.go's own maxRequestFactsBodyBytes uses, for the
	// identical reason: Claude Code resends the whole conversation
	// history on every request. Past it, no tool_result is extracted at
	// all — this file never guesses at a partial one — and the request is
	// still forwarded exactly as it arrived (GW-001): deciding whether an
	// agent may proceed without usable facts is the identity guard's job,
	// never this file's, and this file decides nothing about forwarding
	// either way.
	maxToolCallRecordBodyBytes = 32 << 20 // 32 MiB

	// maxToolResultContentBytes bounds how much of one tool_result
	// block's own content this extractor holds — the same order
	// sse.go's own maxToolUseInputBytes holds for one tool_use block's
	// input. Past it, the content is dropped and the block is reported
	// as truncated (GREC-007), never reassembled from a prefix.
	maxToolResultContentBytes = 8 << 20 // 8 MiB
)

// observedToolResult is one tool_result content block this request
// carries: what it answers (ToolUseID), what it says (Content, the
// block's own "content" field, exactly as sent — a string or a further
// array of blocks, kept as raw JSON either way), and whether the harness
// itself marked it an error or a refusal (IsError) — ADR-0057's own
// finding that "a failed command surfaced as a tool result carrying
// is_error... a refused action surfaced the same way".
type observedToolResult struct {
	ToolUseID   string
	Content     json.RawMessage
	IsError     bool
	Truncated   bool
	ErrorSignal string
}

// extractToolResults reads r's body once, bounded by
// maxToolCallRecordBodyBytes, and returns every tool_result block it
// found — empty, never an error, if the body is absent, malformed, not
// JSON, or over the bound. r.Body is always replaced with a fresh reader
// over exactly the same bytes before this function returns, so the
// request forwards unchanged (GW-001) no matter what was found, the same
// contract facts.go's own ExtractRequestFacts holds for r.
func extractToolResults(r *http.Request) []observedToolResult {
	body := observationBody(r)
	return requestFormat(r).results(body.decoded)
}

// toolResultRawBlock is one Anthropic Messages API content block, read
// loosely: only the fields a tool_result block carries are read, and a
// block of any other type contributes nothing (Type is checked by the
// caller, parseToolResults).
type toolResultRawBlock struct {
	Type      string          `json:"type"`
	ToolUseID string          `json:"tool_use_id"`
	Content   json.RawMessage `json:"content"`
	IsError   bool            `json:"is_error"`
}

// parseToolResults is extractToolResults' pure core: buf in,
// []observedToolResult out, no I/O. A body that is not a JSON object, or a
// message whose content is not a content-block array (the bare-string
// shape a plain text message uses, which can never carry a tool_result),
// contributes nothing rather than erroring — the same "drop what cannot be
// parsed" posture facts.go's own parseRequestFacts and sse.go's own
// scanner both take.
func parseToolResults(buf []byte) []observedToolResult {
	var body struct {
		Messages []struct {
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(buf, &body); err != nil {
		return nil
	}

	var out []observedToolResult
	for _, m := range body.Messages {
		var blocks []toolResultRawBlock
		if err := json.Unmarshal(m.Content, &blocks); err != nil {
			continue
		}
		for _, b := range blocks {
			if b.Type != "tool_result" || b.ToolUseID == "" {
				continue
			}
			content := b.Content
			truncated := false
			if len(content) > maxToolResultContentBytes {
				content = nil
				truncated = true
			}
			out = append(out, observedToolResult{
				ToolUseID: b.ToolUseID, Content: content, IsError: b.IsError, Truncated: truncated,
			})
		}
	}
	return out
}

var _ commitpath.Resolver = (*ToolCallRecorder)(nil)

// LookupPending implements commitpath.Resolver: the relayed tool call with
// this id whose result has not arrived yet, and the run it was relayed on.
// Identifiers seen on multiple pending runs remain ineligible for signing.
func (r *ToolCallRecorder) LookupPending(toolUseID string) (commitpath.RelayedCall, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, call := range r.pending {
		if key.toolUseID == toolUseID && !call.ambiguous && !call.observationIncomplete && !call.recorded && !call.replayed {
			return commitpath.RelayedCall{
				Harness:   call.harness,
				SessionID: call.sessionID, ThreadID: call.threadID,
				WireType:         call.wireType,
				Namespace:        call.namespace,
				RunID:            key.runID,
				WorkingDirectory: call.workingDirectory,
				Tool:             call.tool,
				Input:            append(json.RawMessage(nil), call.input...),
				Truncated:        call.truncated,
				ObservedAt:       call.observedAt,
				Installation:     call.installation,
			}, true
		}
	}
	return commitpath.RelayedCall{}, false
}
