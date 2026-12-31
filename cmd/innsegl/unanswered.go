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
