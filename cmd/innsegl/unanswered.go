// SPDX-License-Identifier: Apache-2.0

package main

// The gateway records tool calls whose result never came: GW-022, ADR-0104.
//
// internal/gateway/unanswered.go holds the pass. This file runs it: once
// when the gateway starts, which takes in whatever an earlier process left
// behind, and then on a timer. It is beside the relay, never in it, and a
// pass that fails is said once and tried again.

import (
	"context"
	"sync/atomic"
	"time"
)

const (
	// unansweredAfter is how long a relayed call may wait for its result
	// before it is recorded without one. It is long on purpose: a call's
	// result arriving after this is not recorded with it, so the bound sits
	// well past any single tool call a harness runs.
	unansweredAfter = 24 * time.Hour
	// unansweredEvery is how often the pass runs.
	unansweredEvery = 10 * time.Minute
)

func keepUnansweredCallsRecorded(ctx context.Context, record func(context.Context, time.Time) (int, error), every, after time.Duration, log *serveLog) {
	failing := false
	once := func() {
		n, err := record(ctx, time.Now().Add(-after))
		if ctx.Err() != nil {
			return
		}
		if n > 0 {
			log.info("recorded tool calls whose result never came", "calls", n, "waited", after.String())
		}
		switch {
		case err != nil && !failing:
			failing = true
			log.warn("tool calls with no result are not being recorded: they stay stored and are tried again",
				"err", err)
		case err == nil && failing:
			failing = false
			log.info("tool calls with no result are being recorded again")
		}
	}

	once()
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			once()
		}
	}
}

// beforeExpiry is how the reaper's announcement of a run it is about to
// withdraw from (spire.ReaperConfig.BeforeExpiry) reaches the gateway's
// recorder: GW-024, ADR-0105. Both run in this one process by default
// (ADR-0056, ADR-0060) and are opened apart, so the gateway leaves its
// recorder here while it is open. Where the reaper runs in a process of its
// own, nothing is here, and the calls of a withdrawn run stay held (GW-023).
var beforeExpiry atomic.Pointer[func(ctx context.Context, runID string)]

// recordBeforeExpiryWith registers the open gateway's recorder, and returns
// what the gateway calls as it closes.
func recordBeforeExpiryWith(record func(context.Context, string) (int, error), log *serveLog) (closed func()) {
	told := func(ctx context.Context, runID string) {
		n, err := record(ctx, runID)
		if n > 0 {
			log.info("recorded a run's waiting tool calls before its withdrawal", "run_id", runID, "calls", n)
		}
		if err != nil {
			log.warn("a run's waiting tool calls were not all recorded before its withdrawal: they stay stored",
				"run_id", runID, "err", err)
		}
	}
	beforeExpiry.Store(&told)
	return func() { beforeExpiry.CompareAndSwap(&told, nil) }
}

// announceRunBeforeExpiry is what the reaper is given as BeforeExpiry.
func announceRunBeforeExpiry(ctx context.Context, runID string) {
	if told := beforeExpiry.Load(); told != nil {
		(*told)(ctx, runID)
	}
}
