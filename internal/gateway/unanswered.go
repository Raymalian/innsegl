// SPDX-License-Identifier: Apache-2.0

package gateway

// A tool call whose result never comes: GW-022, ADR-0104.
//
// record.go records a complete call when its result arrives, or when the
// bounded pending set pushes it out. A session that simply ends between the
// two leaves its last calls waiting for good: the harness was stopped, the
// machine slept, the network went. Those calls were relayed to the harness
// and may well have run, and nothing in the ledger said so.
//
// RecordUnanswered closes that. It records, input-only, every call that has
// waited since before the instant it is given, from two places:
//
//   - the pending set in memory, for the gateway that is running;
//   - the call-state store on disk, for calls a gateway that has since
//     restarted left behind, and for a paired call whose recording failed.
//
// It is called on a timer by the gateway's own process (cmd/innsegl). It
// takes no part in relaying: a call is recorded late by this pass, never
// held up for it.

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// HoldUnansweredWhile sets the question RecordUnanswered asks of each run
// before it records one of its calls: GW-023. A tool_call is the run's own
// activity, and activity newer than a withdrawal makes a run active again
// (ADR-0052). A call recorded late for a run whose credential was withdrawn
// in the meantime would bring that run back with no agent behind it. While
// `held` says so, the run's calls stay stored and are not recorded. A state
// that cannot be read holds too, and is reported.
func (r *ToolCallRecorder) HoldUnansweredWhile(held func(ctx context.Context, runID string) (bool, error)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.holdUnanswered = held
}

// RecordUnanswered records every call observed before `before` that has not
// been recorded, and returns how many it recorded. A call it could not
// record stays where the next pass finds it, and is reported in the error.
func (r *ToolCallRecorder) RecordUnanswered(ctx context.Context, before time.Time) (int, error) {
	type waiting struct {
		key  pendingKey
		call pendingCall
	}
	var due []waiting
	r.mu.Lock()
	hold := r.holdUnanswered
	for key, call := range r.pending {
		if call.recorded || !call.observedAt.Before(before) {
			continue
		}
		due = append(due, waiting{key: key, call: call})
	}
	r.mu.Unlock()

	var failures []error
	// One answer per run and pass: a run's calls are held or not together.
	answers := map[string]bool{}
	heldNow := func(runID string) bool {
		if hold == nil {
			return false
		}
		if answer, asked := answers[runID]; asked {
			return answer
		}
		answer, err := hold(ctx, runID)
		if err != nil {
			failures = append(failures, fmt.Errorf("gateway: run %q: %w", runID, err))
			answer = true
		}
		answers[runID] = answer
		return answer
	}

	recorded := 0
	for _, w := range due {
		if heldNow(w.key.runID) {
			continue
		}
		// Taken out only now, and only if its result has not just arrived.
		r.mu.Lock()
		_, still := r.pending[w.key]
		if still {
			delete(r.pending, w.key)
			r.order = removePendingKey(r.order, w.key)
		}
		r.mu.Unlock()
		if !still {
			continue
		}
		w.call.unanswered = true
		//nolint:contextcheck // a recording runs on its own bounded clock, as every other recording does
		err := r.recordAsync(w.key.runID, w.key.toolUseID, w.call, nil, "", false)
		if err == nil {
			recorded++
			continue
		}
		failures = append(failures, err)
		if r.states != nil {
			continue // the store still holds it; the pass below retries it
		}
		// Nothing else holds this call: put it back for the next pass.
		r.mu.Lock()
		if _, exists := r.pending[w.key]; !exists {
			r.pending[w.key] = w.call
			r.order = append(r.order, w.key)
		}
		r.mu.Unlock()
	}
	if r.states == nil {
		return recorded, errors.Join(failures...)
	}

	left, err := r.states.unrecorded(before)
	if err != nil {
		failures = append(failures, err)
	}
	for _, state := range left {
		if ctx.Err() != nil {
			failures = append(failures, ctx.Err())
			break
		}
		if heldNow(state.RunID) {
			continue
		}
		call := state.pending()
		call.unanswered = true
		// A stored payload (a paired call whose recording failed) is sent as
		// it was stored, result and all: recordDurable prefers it.
		//nolint:contextcheck // as above
		if err := r.recordAsync(state.RunID, state.CallID, call, nil, "", false); err != nil {
			failures = append(failures, err)
			continue
		}
		recorded++
	}
	return recorded, errors.Join(failures...)
}
