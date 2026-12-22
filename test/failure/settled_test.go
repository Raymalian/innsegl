// SPDX-License-Identifier: Apache-2.0

//go:build destructive

package failure

import (
	"context"
	"testing"
	"time"
)

// The crash campaign takes its baselines after settled. This is that helper
// on its own: it returns only once a transaction another session has open is
// over, and it returns at once when nothing is at work.
//
// The session here stands in for a killed core's: it holds an uncommitted row
// that a reader cannot yet see, and commits it later. A baseline read before
// settled returns misses the row; one read after it holds it.
func TestCrashHarnessSettledWaitsForWorkInFlight(t *testing.T) {
	c := requireCrashDependencies(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if _, err := c.pool.Exec(ctx, `CREATE TABLE settled_probe (n int)`); err != nil {
		t.Fatalf("create the probe table: %v", err)
	}
	count := func() int {
		t.Helper()
		var n int
		if err := c.pool.QueryRow(ctx, `SELECT count(*) FROM settled_probe`).Scan(&n); err != nil {
			t.Fatalf("count the probe rows: %v", err)
		}
		return n
	}

	quiet := time.Now()
	c.settled(t)
	if took := time.Since(quiet); took > 5*time.Second {
		t.Fatalf("with nothing at work settled took %s", took)
	}

	const held = 1500 * time.Millisecond
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO settled_probe VALUES (1)`); err != nil {
		t.Fatalf("insert: %v", err)
	}
	if got := count(); got != 0 {
		t.Fatalf("a reader sees %d rows of a transaction that has not committed", got)
	}
	committed := make(chan error, 1)
	go func() {
		time.Sleep(held)
		committed <- tx.Commit(ctx)
	}()

	started := time.Now()
	c.settled(t)
	waited := time.Since(started)
	if err := <-committed; err != nil {
		t.Fatalf("commit: %v", err)
	}
	if waited < held-200*time.Millisecond {
		t.Fatalf("settled returned after %s while a transaction was open for %s", waited, held)
	}
	if got := count(); got != 1 {
		t.Fatalf("after settled the reader sees %d rows, want the 1 that was in flight", got)
	}
}
