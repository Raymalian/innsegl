// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"context"
	"errors"
	"strings"
	"testing"

	"innsegl.dev/innsegl/internal/event"
	"innsegl.dev/innsegl/migrations"
)

// LED-050 (PROPOSED for doc 07, ADR-0103): a fold moves the mark to the
// newest event and stores one row per run; a second fold while one holds the
// lock does nothing and says so; a store that cannot reach the ledger reports
// that as unavailable.
func TestLED050FoldRunIndex(t *testing.T) {
	s, dsn := newStore(t)
	ctx := t.Context()

	if through, busy, err := s.FoldRunIndex(ctx); err != nil || busy || through != 0 {
		t.Fatalf("a fold of an empty ledger = %d, busy %v, %v; want 0, false, nil", through, busy, err)
	}
	for i := 0; i < 3; i++ {
		if _, err := s.Append(ctx, runScopedBody("run-a", event.EventTypeToolCall, i)); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	if _, err := s.Append(ctx, runScopedBody("run-b", event.EventTypeToolCall, 0)); err != nil {
		t.Fatalf("append: %v", err)
	}

	// Another fold holds the lock: this one must not wait and must not write.
	conn := rawConn(t, dsn)
	tx, berr := conn.Begin(ctx)
	if berr != nil {
		t.Fatal(berr)
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('innsegl.run_index'))`); err != nil {
		t.Fatal(err)
	}
	if through, busy, err := s.FoldRunIndex(ctx); err != nil || !busy || through != 0 {
		t.Fatalf("a fold beside another = %d, busy %v, %v; want 0, true, nil", through, busy, err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	through, busy, err := s.FoldRunIndex(ctx)
	if err != nil || busy || through != 4 {
		t.Fatalf("the fold = %d, busy %v, %v; want 4, false, nil", through, busy, err)
	}
	var rows int
	if qerr := conn.QueryRow(ctx, `SELECT count(*) FROM innsegl.run_index`).Scan(&rows); qerr != nil {
		t.Fatal(qerr)
	}
	if rows != 2 {
		t.Errorf("the index holds %d rows, want one for each of the two runs", rows)
	}

	closed, _ := newStore(t)
	closed.Close()
	_, _, err = closed.FoldRunIndex(context.Background())
	var storeErr *StoreError
	if !errors.As(err, &storeErr) || storeErr.Class != ClassLedgerUnavailable {
		t.Errorf("a fold on a closed store = %v, want %s", err, ClassLedgerUnavailable)
	}
}

// LED-051 (PROPOSED, ADR-0103): the migration's fold dates a run's activity
// and names its event types by this package's own rule and constants. The
// SQL lives in the database so that one function serves every reader and
// the fold; this holds the copy to the original.
func TestLED051TheRunIndexMigrationUsesTheLedgersOwnRule(t *testing.T) {
	all, err := migrations.All()
	if err != nil {
		t.Fatal(err)
	}
	var sql string
	for _, m := range all {
		if m.Version == "0026" {
			sql = m.SQL
		}
	}
	if sql == "" {
		t.Fatal("migration 0026 is not embedded")
	}
	for name, want := range map[string]string{
		"the activity rule":          "FILTER (WHERE " + ActivitySQL + ")",
		"the registration's type":    "event_type = '" + event.EventTypeRunRegistered + "'",
		"the retirement's type":      "event_type = '" + event.EventTypeRunRetired + "'",
		"the withdrawal's type":      "event_type = '" + event.EventTypeRunExpired + "'",
		"the recorded commit's type": "event_type = '" + event.EventTypeCommitRecorded + "'",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("migration 0026 does not carry %s as %q", name, want)
		}
	}
}
