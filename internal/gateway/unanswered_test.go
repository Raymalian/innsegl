// SPDX-License-Identifier: Apache-2.0

package gateway

// GW-022 (PROPOSED for doc 07): a tool call whose result never comes is
// still recorded.
//
// A complete call was recorded when its result arrived, or when the bounded
// pending set pushed it out. A session that ended between the two (the
// harness was stopped, the machine slept, the network went) left its last
// calls in the pending set for good: relayed to the harness, and absent from
// the ledger. RecordUnanswered records such a call, input-only, once it has
// waited past the bound it is given.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func gw022Must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func unansweredBody(t *testing.T, raw []byte) gatewayToolCallBody {
	t.Helper()
	var body gatewayToolCallBody
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("recorded body is not JSON: %v", err)
	}
	return body
}

func TestGW022ACallWithNoResultIsRecordedOnceItHasWaitedLongEnough(t *testing.T) {
	calls := &fakeRecordCalls{}
	rec := NewToolCallRecorder(ToolCallRecorderConfig{record: calls.fn})
	ctx := WithRunID(context.Background(), recTestRunID)
	rec.OnToolUseContext(ctx, recToolUse("toolu_unanswered", "Bash", `{"command":"last"}`))

	// Not yet: the call is younger than the bound, and its result may come.
	n, err := rec.RecordUnanswered(context.Background(), time.Now().Add(-time.Hour))
	if err != nil || n != 0 {
		t.Fatalf("a call younger than the bound: recorded %d, err %v; want 0, nil", n, err)
	}
	if got := rec.PendingCount(); got != 1 || len(calls.snapshot()) != 0 {
		t.Fatalf("a young call was touched: pending %d, recorded %d", got, len(calls.snapshot()))
	}

	n, err = rec.RecordUnanswered(context.Background(), time.Now().Add(time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("a call past the bound: recorded %d, err %v; want 1, nil", n, err)
	}
	got := calls.snapshot()
	if len(got) != 1 || got[0].RunID != recTestRunID || got[0].Tool != "Bash" {
		t.Fatalf("recorded %+v, want the one Bash call of %s", got, recTestRunID)
	}
	body := unansweredBody(t, got[0].Body)
	if body.ResultObserved || body.ToolUseID != "toolu_unanswered" || !strings.Contains(string(body.Input), "last") {
		t.Errorf("body = %+v, want the call's input and no result", body)
	}
	if !strings.Contains(body.Note, "no result") || strings.Contains(body.Note, "evicted") {
		t.Errorf("note = %q, want it to say no result was observed, and not to claim an eviction", body.Note)
	}
	if rec.PendingCount() != 0 {
		t.Errorf("the recorded call is still pending")
	}

	// Its result, should it ever come, has nothing to pair with: one event.
	rec.HandleResults(context.Background(), recTestRunID, RequestFacts{},
		[]observedToolResult{recResult("toolu_unanswered", `"late"`, false)})
	if n, err = rec.RecordUnanswered(context.Background(), time.Now().Add(time.Hour)); err != nil || n != 0 {
		t.Errorf("a second pass: recorded %d, err %v; want 0, nil", n, err)
	}
	if got := len(calls.snapshot()); got != 1 {
		t.Errorf("%d recordings of one call, want 1", got)
	}
}

func TestGW022ACallLeftByAGatewayThatRestartedIsRecorded(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "states")
	store, err := NewCallStateStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	calls := &fakeRecordCalls{}
	ctx := WithRunID(context.Background(), recTestRunID)

	before := NewToolCallRecorder(ToolCallRecorderConfig{CallStates: store, record: calls.fn})
	before.OnToolUseContext(ctx, recToolUse("toolu_left", "Bash", `{"command":"left behind"}`))
	before.OnToolUseContext(ctx, recToolUse("toolu_paired", "Bash", `{"command":"answered"}`))
	before.HandleResults(ctx, recTestRunID, RequestFacts{},
		[]observedToolResult{recResult("toolu_paired", `"done"`, false)})
	waitForCalls(t, calls, 1)
	if drainErr := before.Drain(context.Background()); drainErr != nil {
		t.Fatal(drainErr)
	}

	// The gateway restarts: nothing is pending in memory.
	store, err = NewCallStateStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	after := NewToolCallRecorder(ToolCallRecorderConfig{CallStates: store, record: calls.fn})
	if after.PendingCount() != 0 {
		t.Fatalf("a fresh recorder holds pending calls")
	}

	n, err := after.RecordUnanswered(context.Background(), time.Now().Add(time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("recorded %d, err %v; want the one call left behind", n, err)
	}
	got := calls.snapshot()
	if len(got) != 2 {
		t.Fatalf("%d recordings, want 2: the answered call and the one left behind", len(got))
	}
	body := unansweredBody(t, got[1].Body)
	if body.ToolUseID != "toolu_left" || body.ResultObserved || !strings.Contains(string(body.Input), "left behind") {
		t.Errorf("body = %+v, want toolu_left, input-only", body)
	}

	if n, err = after.RecordUnanswered(context.Background(), time.Now().Add(time.Hour)); err != nil || n != 0 {
		t.Errorf("a second pass: recorded %d, err %v; want 0, nil", n, err)
	}
	if len(calls.snapshot()) != 2 {
		t.Errorf("a recorded call was recorded again")
	}
}

func TestGW022ARecordingThatFailedIsTriedAgainWithItsResult(t *testing.T) {
	store, err := NewCallStateStore(filepath.Join(t.TempDir(), "states"))
	if err != nil {
		t.Fatal(err)
	}
	calls := &fakeRecordCalls{}
	rec := NewToolCallRecorder(ToolCallRecorderConfig{CallStates: store, record: calls.fn})
	ctx := WithRunID(context.Background(), recTestRunID)

	rec.OnToolUseContext(ctx, recToolUse("toolu_lost", "Bash", `{"command":"paired"}`))
	calls.fail(errors.New("the ledger is away"))
	rec.HandleResults(ctx, recTestRunID, RequestFacts{},
		[]observedToolResult{recResult("toolu_lost", `"its result"`, false)})
	waitForCalls(t, calls, 1)
	if drainErr := rec.Drain(context.Background()); drainErr != nil {
		t.Fatal(drainErr)
	}

	// Still failing: the pass says so and gives up nothing.
	if n, awayErr := rec.RecordUnanswered(context.Background(), time.Now().Add(time.Hour)); awayErr == nil || n != 0 {
		t.Fatalf("with the ledger away: recorded %d, err %v; want 0 and an error", n, awayErr)
	}

	calls.fail(nil)
	n, err := rec.RecordUnanswered(context.Background(), time.Now().Add(time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("with the ledger back: recorded %d, err %v; want 1, nil", n, err)
	}
	all := calls.snapshot()
	body := unansweredBody(t, all[len(all)-1].Body)
	if !body.ResultObserved || string(body.Result) != `"its result"` {
		t.Errorf("body = %+v, want the result the gateway had already seen", body)
	}
}

func TestGW022AnUnreadableStoreIsAnErrorNotASilentPass(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "states")
	store, err := NewCallStateStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	rec := NewToolCallRecorder(ToolCallRecorderConfig{CallStates: store, record: (&fakeRecordCalls{}).fn})
	store.root = filepath.Join(dir, "gone")
	if _, err := rec.RecordUnanswered(context.Background(), time.Now().Add(time.Hour)); err == nil {
		t.Fatal("a store that cannot be listed passed as nothing to do")
	}
}

func TestGW022AFailedPassWithNoStoreKeepsTheCallForTheNextOne(t *testing.T) {
	calls := &fakeRecordCalls{}
	rec := NewToolCallRecorder(ToolCallRecorderConfig{record: calls.fn})
	ctx := WithRunID(context.Background(), recTestRunID)
	rec.OnToolUseContext(ctx, recToolUse("toolu_kept", "Bash", `{"command":"kept"}`))

	calls.fail(errors.New("the ledger is away"))
	if n, err := rec.RecordUnanswered(context.Background(), time.Now().Add(time.Hour)); err == nil || n != 0 {
		t.Fatalf("with the ledger away: recorded %d, err %v; want 0 and an error", n, err)
	}
	if got := rec.PendingCount(); got != 1 {
		t.Fatalf("the call was dropped after a failed recording: pending %d, want 1", got)
	}

	calls.fail(nil)
	if n, err := rec.RecordUnanswered(context.Background(), time.Now().Add(time.Hour)); err != nil || n != 1 {
		t.Fatalf("with the ledger back: recorded %d, err %v; want 1, nil", n, err)
	}
	if rec.PendingCount() != 0 {
		t.Errorf("the recorded call is still pending")
	}
}

func TestGW022AnUnreadableObservationIsReportedAndHidesNoOther(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "states")
	store, err := NewCallStateStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	calls := &fakeRecordCalls{}
	rec := NewToolCallRecorder(ToolCallRecorderConfig{CallStates: store, record: calls.fn})
	ctx := WithRunID(context.Background(), recTestRunID)
	rec.OnToolUseContext(ctx, recToolUse("toolu_good", "Bash", `{"command":"good"}`))

	// A second run's directory holds one observation that is not valid, a
	// file that is not an observation, and beside them a stray file.
	other := filepath.Join(dir, "run-gw022-other")
	gw022Must(t, os.MkdirAll(other, 0o700))
	for name, content := range map[string]string{
		callStatePrefix + "bad" + callStateSuffix: "not json",
		"body.json": "{}",
	} {
		gw022Must(t, os.WriteFile(filepath.Join(other, name), []byte(content), 0o600))
	}
	gw022Must(t, os.WriteFile(filepath.Join(dir, "stray"), nil, 0o600))

	restarted := NewToolCallRecorder(ToolCallRecorderConfig{CallStates: store, record: calls.fn})
	n, err := restarted.RecordUnanswered(context.Background(), time.Now().Add(time.Hour))
	if n != 1 {
		t.Errorf("recorded %d, want the one readable call", n)
	}
	if err == nil || !strings.Contains(err.Error(), "run-gw022-other") {
		t.Errorf("err = %v, want it to name the run whose observation is unreadable", err)
	}
}

func TestGW022ASettledRunIsNotReadAgainUntilItChanges(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "states")
	store, err := NewCallStateStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	calls := &fakeRecordCalls{}
	rec := NewToolCallRecorder(ToolCallRecorderConfig{CallStates: store, record: calls.fn})
	ctx := WithRunID(context.Background(), recTestRunID)
	rec.OnToolUseContext(ctx, recToolUse("toolu_first", "Bash", `{"command":"first"}`))
	if n, err := rec.RecordUnanswered(context.Background(), time.Now().Add(time.Hour)); err != nil || n != 1 {
		t.Fatalf("recorded %d, err %v; want 1, nil", n, err)
	}

	// The directory last changed long enough ago to be settled.
	runDir := filepath.Join(dir, recTestRunID)
	old := time.Now().Add(-time.Hour)
	gw022Must(t, os.Chtimes(runDir, old, old))
	if left, err := store.unrecorded(func(string, time.Time) bool { return true }, ""); err != nil || len(left) != 0 {
		t.Fatalf("left %d, err %v; want none", len(left), err)
	}
	if _, settled := store.settled[recTestRunID]; !settled {
		t.Fatalf("a run with every call recorded was not marked settled")
	}
	// Settled: the directory is skipped, even with a file in it gone bad.
	bad := filepath.Join(runDir, callStatePrefix+"bad"+callStateSuffix)
	gw022Must(t, os.WriteFile(bad, []byte("not json"), 0o600))
	gw022Must(t, os.Chtimes(runDir, old, old))
	if _, err := store.unrecorded(func(string, time.Time) bool { return true }, ""); err != nil {
		t.Fatalf("a settled, unchanged run was read again: %v", err)
	}
	// Changed: it is read again.
	gw022Must(t, os.Chtimes(runDir, time.Now(), time.Now()))
	if _, err := store.unrecorded(func(string, time.Time) bool { return true }, ""); err == nil {
		t.Fatal("a run that changed was still skipped")
	}
}

func TestGW022APassStopsWhenTheGatewayIsClosing(t *testing.T) {
	store, err := NewCallStateStore(filepath.Join(t.TempDir(), "states"))
	if err != nil {
		t.Fatal(err)
	}
	calls := &fakeRecordCalls{}
	first := NewToolCallRecorder(ToolCallRecorderConfig{CallStates: store, record: calls.fn})
	first.OnToolUseContext(WithRunID(context.Background(), recTestRunID), recToolUse("toolu_closing", "Bash", `{}`))

	restarted := NewToolCallRecorder(ToolCallRecorderConfig{CallStates: store, record: calls.fn})
	closed, cancel := context.WithCancel(context.Background())
	cancel()
	n, err := restarted.RecordUnanswered(closed, time.Now().Add(time.Hour))
	if n != 0 || !errors.Is(err, context.Canceled) {
		t.Errorf("recorded %d, err %v; want 0 and the cancellation", n, err)
	}
	if len(calls.snapshot()) != 0 {
		t.Errorf("a closing gateway still recorded")
	}
}

// GW-023 (PROPOSED for doc 07): a late record must not bring a run back.
//
// A tool_call is the run's own activity, and activity newer than a withdrawal
// makes the run active again (ADR-0052). A call recorded a day late for a run
// whose credential was withdrawn in the meantime did exactly that: the run
// showed as active with no agent behind it, and the identity check then
// reported its missing entry. Such a call is held, stored, until the run is
// active again or has ended.
func TestGW023ACallOfAWithdrawnRunIsHeldNotRecorded(t *testing.T) {
	for _, withStore := range []bool{false, true} {
		t.Run(map[bool]string{false: "pending set", true: "call store"}[withStore], func(t *testing.T) {
			calls := &fakeRecordCalls{}
			cfg := ToolCallRecorderConfig{record: calls.fn}
			if withStore {
				store, err := NewCallStateStore(filepath.Join(t.TempDir(), "states"))
				if err != nil {
					t.Fatal(err)
				}
				cfg.CallStates = store
			}
			rec := NewToolCallRecorder(cfg)
			rec.OnToolUseContext(WithRunID(context.Background(), "run-gw023-withdrawn"), recToolUse("toolu_held", "Bash", `{"command":"held"}`))
			rec.OnToolUseContext(WithRunID(context.Background(), "run-gw023-active"), recToolUse("toolu_free", "Bash", `{"command":"free"}`))
			if withStore {
				// A restart: only the store holds them.
				rec = NewToolCallRecorder(cfg)
			}

			withdrawn := true
			asked := 0
			rec.HoldUnansweredWhile(func(_ context.Context, runID string) (bool, error) {
				asked++
				return withdrawn && runID == "run-gw023-withdrawn", nil
			})

			n, err := rec.RecordUnanswered(context.Background(), time.Now().Add(time.Hour))
			if err != nil || n != 1 {
				t.Fatalf("recorded %d, err %v; want only the active run's call", n, err)
			}
			got := calls.snapshot()
			if len(got) != 1 || got[0].RunID != "run-gw023-active" {
				t.Fatalf("recorded %+v, want the active run's call alone", got)
			}
			if asked == 0 {
				t.Fatal("the run's state was never asked")
			}

			// The run is active again, or has ended: its call is recorded.
			withdrawn = false
			n, err = rec.RecordUnanswered(context.Background(), time.Now().Add(time.Hour))
			if err != nil || n != 1 {
				t.Fatalf("once the hold is over: recorded %d, err %v; want 1, nil", n, err)
			}
			if got := calls.snapshot(); len(got) != 2 || got[1].RunID != "run-gw023-withdrawn" {
				t.Fatalf("recorded %+v, want the held call second", got)
			}
		})
	}
}

func TestGW023ARunWhoseStateCannotBeReadIsHeldAndSaidSo(t *testing.T) {
	calls := &fakeRecordCalls{}
	rec := NewToolCallRecorder(ToolCallRecorderConfig{record: calls.fn})
	rec.OnToolUseContext(WithRunID(context.Background(), recTestRunID), recToolUse("toolu_unknown", "Bash", `{}`))
	rec.HoldUnansweredWhile(func(context.Context, string) (bool, error) {
		return false, errors.New("the chain is away")
	})
	n, err := rec.RecordUnanswered(context.Background(), time.Now().Add(time.Hour))
	if n != 0 || err == nil || !strings.Contains(err.Error(), "the chain is away") {
		t.Fatalf("recorded %d, err %v; want 0 and the read failure", n, err)
	}
	if rec.PendingCount() != 1 || len(calls.snapshot()) != 0 {
		t.Errorf("a call was recorded or dropped for a run whose state is unknown")
	}
}

// GW-024 (PROPOSED for doc 07), ADR-0105: a run about to be withdrawn from
// has its waiting calls recorded at once, whatever their age, so they land
// before the withdrawal. Other runs' calls are left alone.
func TestGW024ARunsWaitingCallsAreRecordedWhenItIsAboutToBeWithdrawnFrom(t *testing.T) {
	for _, withStore := range []bool{false, true} {
		t.Run(map[bool]string{false: "pending set", true: "call store"}[withStore], func(t *testing.T) {
			calls := &fakeRecordCalls{}
			cfg := ToolCallRecorderConfig{record: calls.fn}
			if withStore {
				store, err := NewCallStateStore(filepath.Join(t.TempDir(), "states"))
				if err != nil {
					t.Fatal(err)
				}
				cfg.CallStates = store
			}
			rec := NewToolCallRecorder(cfg)
			rec.OnToolUseContext(WithRunID(context.Background(), "run-gw024-closing"), recToolUse("toolu_closing_a", "Bash", `{"command":"a"}`))
			rec.OnToolUseContext(WithRunID(context.Background(), "run-gw024-closing"), recToolUse("toolu_closing_b", "Bash", `{"command":"b"}`))
			rec.OnToolUseContext(WithRunID(context.Background(), "run-gw024-other"), recToolUse("toolu_other", "Bash", `{"command":"other"}`))
			if withStore {
				rec = NewToolCallRecorder(cfg) // a restart: only the store holds them
			}
			// The hold does not apply: the run is not withdrawn yet, and this
			// is the last moment its calls can be recorded without reviving it.
			rec.HoldUnansweredWhile(func(context.Context, string) (bool, error) { return true, nil })

			n, err := rec.RecordUnansweredOf(context.Background(), "run-gw024-closing")
			if err != nil || n != 2 {
				t.Fatalf("recorded %d, err %v; want the run's two calls", n, err)
			}
			for _, got := range calls.snapshot() {
				if got.RunID != "run-gw024-closing" {
					t.Errorf("recorded a call of %s", got.RunID)
				}
				if body := unansweredBody(t, got.Body); body.ResultObserved || !strings.Contains(body.Note, "no result") {
					t.Errorf("body = %+v, want input-only with the note", body)
				}
			}
			if n, err = rec.RecordUnansweredOf(context.Background(), "run-gw024-closing"); err != nil || n != 0 {
				t.Errorf("a second time: recorded %d, err %v; want 0, nil", n, err)
			}
		})
	}
}
