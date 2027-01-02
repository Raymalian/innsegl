// SPDX-License-Identifier: Apache-2.0

package gateway

// GW-026 (PROPOSED for doc 07): a result that reaches the gateway before its
// call is kept, and paired when the call arrives from the client journal.
//
// MEASURED on a deployment, 2026-12-30 to 2027-01-01: three model replies,
// each delivered late through the client journal (ADR-0068), whose tool calls
// were never paired with a result. Each was recorded input-only a day later
// (ADR-0104), and the harness's telemetry reported a result for every one:
// thirteen `ledger_drift_detected` alerts for results that did exist. The
// request carrying a call's result can pass through live before the journal
// delivers the exchange that made the call; a result with no call known was
// dropped, and a conversation that sent nothing further never offered it
// again.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"innsegl.dev/innsegl/internal/clientjournal"
)

func gw026Recorder(t *testing.T, cfg ToolCallRecorderConfig) (*ToolCallRecorder, *fakeRecordCalls) {
	t.Helper()
	store, err := NewCallStateStore(t.TempDir())
	gw022Must(t, err)
	calls := &fakeRecordCalls{}
	cfg.CallStates, cfg.record = store, calls.fn
	return NewToolCallRecorder(cfg), calls
}

func gw026Journaled() context.Context {
	return WithJournalEntry(WithRunID(context.Background(), recTestRunID), "sha256:journal-entry")
}

func TestGW026AResultThatCameBeforeItsJournaledCallIsPairedWithIt(t *testing.T) {
	rec, calls := gw026Recorder(t, ToolCallRecorderConfig{})

	// The request carrying the result passes through live, first.
	rec.HandleResults(context.Background(), recTestRunID, RequestFacts{},
		[]observedToolResult{recResult("toolu_early", `"file contents"`, false)})
	if got := rec.EarlyResultCount(); got != 1 {
		t.Fatalf("a result with no call known: %d kept, want 1", got)
	}

	// Then the journal delivers the exchange whose reply made the call.
	rec.OnToolUseContext(gw026Journaled(), recToolUse("toolu_early", "Read", `{"file_path":"a.go"}`))
	gw022Must(t, rec.Drain(t.Context()))

	got := calls.snapshot()
	if len(got) != 1 {
		t.Fatalf("recorded %d events, want the one paired call", len(got))
	}
	body := unansweredBody(t, got[0].Body)
	if !body.ResultObserved || !strings.Contains(string(body.Result), "file contents") {
		t.Errorf("body = %+v, want the call paired with the result that came first", body)
	}
	if body.JournalEntry != "sha256:journal-entry" || !strings.Contains(string(body.Input), "a.go") {
		t.Errorf("body = %+v, want the call's own input and its journal entry", body)
	}
	if !strings.Contains(body.Note, "before") {
		t.Errorf("note = %q, want it to say the result reached the gateway before the call", body.Note)
	}
	if rec.PendingCount() != 0 || rec.EarlyResultCount() != 0 {
		t.Errorf("after pairing: %d pending, %d results kept; want 0, 0", rec.PendingCount(), rec.EarlyResultCount())
	}
	// Nothing is left for the day-later pass to record a second time.
	if n, err := rec.RecordUnanswered(context.Background(), time.Now().Add(time.Hour)); err != nil || n != 0 {
		t.Errorf("the unanswered pass: recorded %d, err %v; want 0, nil", n, err)
	}
}

// A call the gateway relayed live is always seen before its result: the
// harness learns of the call from the gateway. A result of that id seen
// earlier is not that call's, and is not paired with it.
func TestGW026ALiveCallIsNotPairedWithAResultSeenBeforeIt(t *testing.T) {
	rec, calls := gw026Recorder(t, ToolCallRecorderConfig{})
	rec.HandleResults(context.Background(), recTestRunID, RequestFacts{},
		[]observedToolResult{recResult("toolu_live", `"earlier"`, false)})

	rec.OnToolUseContext(WithRunID(context.Background(), recTestRunID),
		recToolUse("toolu_live", "Bash", `{"command":"ls"}`))
	gw022Must(t, rec.Drain(t.Context()))

	if len(calls.snapshot()) != 0 || rec.PendingCount() != 1 {
		t.Errorf("a live call: %d recorded, %d pending; want it waiting for its own result",
			len(calls.snapshot()), rec.PendingCount())
	}
}

// Every request resends the whole conversation, so the result of a call
// already recorded comes by again on each one. It is not kept.
func TestGW026AResultOfACallAlreadyRecordedIsNotKept(t *testing.T) {
	rec, calls := gw026Recorder(t, ToolCallRecorderConfig{})
	ctx := WithRunID(context.Background(), recTestRunID)
	rec.OnToolUseContext(ctx, recToolUse("toolu_done", "Bash", `{"command":"ls"}`))
	result := []observedToolResult{recResult("toolu_done", `"ok"`, false)}
	rec.HandleResults(ctx, recTestRunID, RequestFacts{}, result)
	gw022Must(t, rec.Drain(t.Context()))
	if len(calls.snapshot()) != 1 {
		t.Fatalf("recorded %d, want the one paired call", len(calls.snapshot()))
	}

	rec.HandleResults(ctx, recTestRunID, RequestFacts{}, result)
	rec.HandleResults(ctx, recTestRunID, RequestFacts{}, result)
	if got := rec.EarlyResultCount(); got != 0 {
		t.Errorf("a resent result of a recorded call: %d kept, want 0", got)
	}
}

// The same early result offered again by a resent history is kept once.
func TestGW026AnEarlyResultResentIsKeptOnce(t *testing.T) {
	rec, _ := gw026Recorder(t, ToolCallRecorderConfig{})
	result := []observedToolResult{recResult("toolu_again", `"x"`, false)}
	for range 3 {
		rec.HandleResults(context.Background(), recTestRunID, RequestFacts{}, result)
	}
	if got := rec.EarlyResultCount(); got != 1 {
		t.Errorf("%d kept, want 1", got)
	}
}

// What is kept is bounded, by count and by size: the oldest goes first, and
// one result too large for the bound is not kept at all.
func TestGW026EarlyResultsAreBounded(t *testing.T) {
	rec, calls := gw026Recorder(t, ToolCallRecorderConfig{MaxEarlyResults: 2})
	for _, id := range []string{"toolu_1", "toolu_2", "toolu_3"} {
		rec.HandleResults(context.Background(), recTestRunID, RequestFacts{},
			[]observedToolResult{recResult(id, `"r"`, false)})
	}
	if got := rec.EarlyResultCount(); got != 2 {
		t.Fatalf("%d kept, want the bound of 2", got)
	}
	// The oldest was dropped: its call, arriving now, waits unpaired.
	rec.OnToolUseContext(gw026Journaled(), recToolUse("toolu_1", "Read", `{}`))
	gw022Must(t, rec.Drain(t.Context()))
	if len(calls.snapshot()) != 0 || rec.PendingCount() != 1 {
		t.Errorf("the dropped result's call: %d recorded, %d pending; want 0, 1",
			len(calls.snapshot()), rec.PendingCount())
	}

	small, _ := gw026Recorder(t, ToolCallRecorderConfig{MaxEarlyResultBytes: 8})
	small.HandleResults(context.Background(), recTestRunID, RequestFacts{},
		[]observedToolResult{recResult("toolu_big", `"larger than eight bytes"`, false)})
	if got := small.EarlyResultCount(); got != 0 {
		t.Errorf("a result larger than the size bound: %d kept, want 0", got)
	}
}

// A kept result is not kept for ever: past the bound it pairs with nothing.
func TestGW026AnEarlyResultIsNotUsedPastItsBound(t *testing.T) {
	rec, calls := gw026Recorder(t, ToolCallRecorderConfig{EarlyResultFor: time.Nanosecond})
	rec.HandleResults(context.Background(), recTestRunID, RequestFacts{},
		[]observedToolResult{recResult("toolu_stale", `"old"`, false)})
	time.Sleep(2 * time.Millisecond)

	rec.OnToolUseContext(gw026Journaled(), recToolUse("toolu_stale", "Read", `{}`))
	gw022Must(t, rec.Drain(t.Context()))
	if len(calls.snapshot()) != 0 || rec.PendingCount() != 1 || rec.EarlyResultCount() != 0 {
		t.Errorf("a stale result: %d recorded, %d pending, %d kept; want 0, 1, 0",
			len(calls.snapshot()), rec.PendingCount(), rec.EarlyResultCount())
	}
}

// Whether a call was ever seen is read from the stored observations. With no
// store, a result with no pending call may be one already recorded, so
// nothing is kept.
func TestGW026NothingIsKeptWithoutStoredObservations(t *testing.T) {
	rec := NewToolCallRecorder(ToolCallRecorderConfig{record: (&fakeRecordCalls{}).fn})
	rec.HandleResults(context.Background(), recTestRunID, RequestFacts{},
		[]observedToolResult{recResult("toolu_unknown", `"x"`, false)})
	if got := rec.EarlyResultCount(); got != 0 {
		t.Errorf("%d kept, want 0", got)
	}
}

// A result kept under one run is not paired with a call of another.
func TestGW026AnEarlyResultPairsOnlyWithinItsRun(t *testing.T) {
	rec, calls := gw026Recorder(t, ToolCallRecorderConfig{})
	rec.HandleResults(context.Background(), "run-0000000000000000000000000000ffff", RequestFacts{},
		[]observedToolResult{recResult("toolu_other", `"x"`, false)})
	rec.OnToolUseContext(gw026Journaled(), recToolUse("toolu_other", "Read", `{}`))
	gw022Must(t, rec.Drain(t.Context()))
	if len(calls.snapshot()) != 0 || rec.PendingCount() != 1 {
		t.Errorf("another run's result: %d recorded, %d pending; want 0, 1",
			len(calls.snapshot()), rec.PendingCount())
	}
}

// The whole path, as it was measured: the request carrying a result passes
// the gateway's guards live, and the signed journal entry whose reply made
// the call is imported afterwards.
func TestGW026AJournalEntryImportedAfterItsResultIsRecordedWithIt(t *testing.T) {
	dir := t.TempDir()
	states, err := NewCallStateStore(filepath.Join(dir, "states"))
	gw022Must(t, err)
	calls := &fakeRecordCalls{}
	rec := NewToolCallRecorder(ToolCallRecorderConfig{CallStates: states, record: calls.fn})
	identity := guardFunc(func(r *http.Request) (*http.Request, *Refusal) {
		return r.WithContext(WithRunID(r.Context(), recTestRunID)), nil
	})
	results := NewToolCallRecordGuard(rec)

	// Live: the next request of the conversation, with the call's result.
	live := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/messages", strings.NewReader(
		`{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"listing"}]}]}`))
	live, refusal := identity.Check(live)
	if refusal != nil {
		t.Fatalf("identity refused: %+v", refusal)
	}
	if _, refusal = results.Check(live); refusal != nil {
		t.Fatalf("the record guard refused: %+v", refusal)
	}
	if len(calls.snapshot()) != 0 || rec.EarlyResultCount() != 1 {
		t.Fatalf("before the import: %d recorded, %d results kept; want 0, 1",
			len(calls.snapshot()), rec.EarlyResultCount())
	}

	// Afterwards: the journal delivers the exchange whose reply made toolu_1.
	p := &Proxy{ToolUse: rec, Guards: []Guard{identity, results}}
	im, err := NewJournalImporter(JournalImporterConfig{
		Store: NewFileJournalStore(filepath.Join(dir, "imports")), Replayer: p,
	})
	gw022Must(t, err)
	chain := newJournalChain(t, cgInstA)
	entry := chain.next(t, nil)
	got := im.Import(t.Context(), cgInstA, &chain.key.PublicKey, []clientjournal.Sealed{entry})
	if len(got) != 1 || got[0].Status != clientjournal.ImportRecorded {
		t.Fatalf("import: %+v", got)
	}
	gw022Must(t, rec.Drain(t.Context()))

	recorded := calls.snapshot()
	if len(recorded) != 1 {
		t.Fatalf("recorded %d events, want the one paired call", len(recorded))
	}
	body := unansweredBody(t, recorded[0].Body)
	if !body.ResultObserved || !strings.Contains(string(body.Result), "listing") ||
		body.Tool != "Bash" || body.JournalEntry != entry.Hash() {
		t.Errorf("body = %+v, want the journaled Bash call with the result seen first", body)
	}
	if rec.PendingCount() != 0 {
		t.Errorf("%d calls still pending; the day-later pass would record one input-only", rec.PendingCount())
	}
}
