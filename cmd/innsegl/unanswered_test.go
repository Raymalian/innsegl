// SPDX-License-Identifier: Apache-2.0

package main

// GW-022 (PROPOSED for doc 07): the gateway's own process runs the pass that
// records tool calls whose result never came, on a timer and at start.

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGW022TheGatewayKeepsUnansweredCallsRecorded(t *testing.T) {
	var (
		mu      sync.Mutex
		calls   int
		bounds  []time.Time
		fail    = true
		pending = 0
	)
	record := func(_ context.Context, before time.Time) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		bounds = append(bounds, before)
		if fail {
			return 0, errors.New("the ledger is away")
		}
		n := pending
		pending = 0
		return n, nil
	}
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return calls
	}
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}

	out := &lockedBuffer{}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	started := time.Now()
	go func() {
		keepUnansweredCallsRecorded(ctx, record, 5*time.Millisecond, time.Hour, newServeLog(out))
		close(done)
	}()

	waitFor("four failed passes", func() bool { return count() >= 4 })
	const failing = "tool calls with no result are not being recorded"
	if got := strings.Count(out.String(), failing); got != 1 {
		t.Errorf("a pass that keeps failing was said %d times, want once:\n%s", got, out.String())
	}
	if !strings.Contains(out.String(), "level=WARN") {
		t.Errorf("a failing pass is not a warning:\n%s", out.String())
	}

	mu.Lock()
	fail = false
	pending = 3
	mu.Unlock()
	const said = "recorded tool calls whose result never came"
	waitFor("the recording to be said", func() bool { return strings.Contains(out.String(), said) })
	if !strings.Contains(out.String(), "calls=3") {
		t.Errorf("the count is not in the line:\n%s", out.String())
	}
	at := count()
	waitFor("three more passes", func() bool { return count() >= at+3 })
	if got := strings.Count(out.String(), said); got != 1 {
		t.Errorf("a pass that recorded nothing still said so: %d lines, want 1\n%s", got, out.String())
	}

	// Every pass asks for calls that have waited the whole bound, no less.
	mu.Lock()
	for _, before := range bounds {
		if before.After(time.Now().Add(-time.Hour)) || before.Before(started.Add(-time.Hour-time.Minute)) {
			t.Errorf("a pass asked for calls before %s, want one hour back from its own clock", before)
		}
	}
	mu.Unlock()

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop did not stop with its context")
	}
}

// GW-024 (PROPOSED for doc 07), ADR-0105: the reaper and the gateway run in
// one process by default. The reaper's announcement reaches the gateway's
// recorder while a gateway is open, and nowhere otherwise.
func TestGW024TheReapersAnnouncementReachesTheOpenGateway(t *testing.T) {
	out := &lockedBuffer{}
	log := newServeLog(out)

	// No gateway in this process: the announcement goes nowhere, quietly.
	announceRunBeforeExpiry(t.Context(), "run-nobody")

	var asked []string
	fail := false
	closeGateway := recordBeforeExpiryWith(func(_ context.Context, runID string) (int, error) {
		asked = append(asked, runID)
		if fail {
			return 0, errors.New("the ledger is away")
		}
		return 2, nil
	}, log)

	announceRunBeforeExpiry(t.Context(), "run-closing")
	if len(asked) != 1 || asked[0] != "run-closing" {
		t.Fatalf("asked for %v, want run-closing", asked)
	}
	if !strings.Contains(out.String(), "recorded a run's waiting tool calls before its withdrawal") ||
		!strings.Contains(out.String(), "calls=2") || !strings.Contains(out.String(), "run-closing") {
		t.Errorf("the recording was not said with its run and count:\n%s", out.String())
	}

	fail = true
	announceRunBeforeExpiry(t.Context(), "run-failing")
	if !strings.Contains(out.String(), "level=WARN") || !strings.Contains(out.String(), "run-failing") {
		t.Errorf("a failure was not a warning naming the run:\n%s", out.String())
	}

	closeGateway()
	announceRunBeforeExpiry(t.Context(), "run-after-close")
	if len(asked) != 2 {
		t.Errorf("a closed gateway was still asked: %v", asked)
	}
}
