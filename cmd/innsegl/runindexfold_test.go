// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// OPS-254 (PROPOSED for doc 07, ADR-0103): the core keeps the stored run
// index folded: once at start and then on a period. A fold that fails is
// said once, not on every period, and never stops the core; the next one
// that succeeds is said too.
func TestOPS254TheCoreKeepsTheRunIndexFolded(t *testing.T) {
	var (
		mu    sync.Mutex
		calls int
		fail  = true
	)
	fold := func(context.Context) (int64, bool, error) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if fail {
			return 0, false, errors.New("function innsegl.fold_run_index() does not exist")
		}
		return int64(calls), false, nil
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
	go func() {
		keepRunIndexFolded(ctx, fold, 5*time.Millisecond, newServeLog(out))
		close(done)
	}()

	waitFor("four failed folds", func() bool { return count() >= 4 })
	const failing = "the stored run index is not being folded"
	if got := strings.Count(out.String(), failing); got != 1 {
		t.Errorf("a fold that keeps failing was said %d times, want once:\n%s", got, out.String())
	}
	if !strings.Contains(out.String(), "level=WARN") {
		t.Errorf("a failing fold is not a warning:\n%s", out.String())
	}

	mu.Lock()
	fail = false
	mu.Unlock()
	const recovered = "the stored run index is being folded again"
	waitFor("the recovery to be said", func() bool { return strings.Contains(out.String(), recovered) })
	at := count()
	waitFor("three more folds", func() bool { return count() >= at+3 })
	if got := strings.Count(out.String(), recovered); got != 1 {
		t.Errorf("the recovery was said %d times, want once", got)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the fold loop did not stop with its context")
	}
}
