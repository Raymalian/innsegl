// SPDX-License-Identifier: Apache-2.0

package api

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"innsegl.dev/innsegl/internal/erasure"
	"innsegl.dev/innsegl/internal/event"
	"innsegl.dev/innsegl/internal/identity"
	"innsegl.dev/innsegl/internal/ledger"
)

// derivedRunIndexCTE is the run index as it was derived before ADR-0103:
// every event of the ledger, parsed, on every read. It is kept here as the
// statement of what the stored index must equal, and nowhere else.
const derivedRunIndexCTE = `
WITH scoped AS (
    SELECT chain_position, run_id, ts, event_type, source,
           innsegl.resolved_body(convert_from(canonical, 'UTF8')::jsonb) AS body
      FROM innsegl.events
     WHERE run_id IS NOT NULL
), registered AS (
    SELECT run_id, chain_position, ts AS registered_at,
           body->>'spiffe_id'     AS spiffe_id,
           body->>'agent_type'    AS agent_type,
           body->>'task_ref'      AS task_ref,
           body->>'parent_run_id' AS parent_run_id
      FROM scoped
     WHERE event_type = 'run_registered'
), rollup AS MATERIALIZED (
    SELECT run_id,
           max(ts) AS last_event_at,
           count(*) FILTER (WHERE event_type = 'commit_recorded')::int AS commits,
           bool_or(event_type = 'run_retired') AS retired,
           max(ts) FILTER (WHERE event_type = 'run_expired') AS withdrawn_at,
           max(ts) FILTER (WHERE ` + ledger.ActivitySQL + `) AS last_activity_at,
           coalesce(array_agg(DISTINCT body->>'repo')
                    FILTER (WHERE body->>'repo' IS NOT NULL), '{}'::text[]) AS repos
      FROM scoped
     GROUP BY run_id
), cutoff AS (
    SELECT $1::timestamptz AS abandoned_before
), runs AS (
    SELECT r.run_id, r.chain_position, r.registered_at, r.spiffe_id,
           r.agent_type, r.task_ref, r.parent_run_id,
           g.last_event_at, g.commits, g.repos,
           g.withdrawn_at, g.last_activity_at,
           ` + ledger.RunStateSQL + ` AS status
      FROM registered r JOIN rollup g USING (run_id) CROSS JOIN cutoff
)`

// runsAsText is every column of the `runs` relation cte defines, one line per
// run, in run order.
func runsAsText(t *testing.T, s *Store, cte string) string {
	t.Helper()
	var out string
	err := s.pool.QueryRow(t.Context(), cte+`
SELECT coalesce(string_agg(to_jsonb(r)::text, E'\n' ORDER BY r.chain_position), '')
  FROM (SELECT run_id, chain_position, registered_at, spiffe_id, agent_type,
               task_ref, parent_run_id, last_event_at, commits, repos,
               withdrawn_at, last_activity_at, status
          FROM runs) r`, nil).Scan(&out)
	if err != nil {
		t.Fatalf("reading the runs relation: %v", err)
	}
	return out
}

// API-042 (PROPOSED for doc 07, ADR-0103): the stored run index answers
// exactly what deriving the index from every event answers, before it has
// folded anything, after a fold, with events appended since, and after those
// are folded too.
func TestAPI042TheStoredRunIndexEqualsTheDerivedOne(t *testing.T) {
	owner, _, readerDSN := migrated(t)
	ctx := t.Context()
	s, _ := readStore(t, readerDSN)

	calls := 0
	mk := func(runID, eventType, source, repo string) event.Fields {
		f := event.Fields{
			event.FieldEventType: eventType,
			event.FieldRunID:     runID,
			event.FieldSpiffeID:  "spiffe://innsegl.dev/agent/fix-ci/jira-1/" + runID,
			event.FieldSource:    source,
		}
		switch eventType {
		case event.EventTypeRunRegistered:
			f[event.FieldIdempotencyKey] = runID + "-register"
			f[event.FieldAgentType] = "fix-ci"
			f[event.FieldTaskRef] = "JIRA-" + runID
			f[event.FieldRepo] = repo
			f[event.FieldBranch] = "main"
		case event.EventTypeToolCall:
			f[event.FieldToolName] = "observe_tool_call"
			calls++
			f[event.FieldIdempotencyKey] = fmt.Sprintf("%s-call-%d", runID, calls)
		}
		return f
	}
	const one, two = "github.com/innsegl/one", "github.com/innsegl/two"

	same := func(stage string) {
		t.Helper()
		want := runsAsText(t, s, derivedRunIndexCTE)
		got := runsAsText(t, s, runIndexCTE)
		if want == "" {
			t.Fatalf("%s: the derived index lists no run; the fixture proves nothing", stage)
		}
		if got != want {
			t.Errorf("%s: the stored index differs from the derived one\n got:\n%s\nwant:\n%s", stage, got, want)
		}
	}
	through := func() int64 {
		t.Helper()
		var n int64
		if err := s.pool.QueryRow(ctx, `SELECT through FROM innsegl.run_index_mark`).Scan(&n); err != nil {
			t.Fatalf("reading the mark: %v", err)
		}
		return n
	}

	for _, e := range []event.Fields{
		mk("run-alive", event.EventTypeRunRegistered, event.SourceMCP, one),
		mk("run-alive", event.EventTypeToolCall, event.SourceMCP, ""),
		mk("run-quiet", event.EventTypeRunRegistered, event.SourceMCP, two),
		mk("run-quiet", event.EventTypeRunExpired, event.SourceReaper, ""),
		mk("run-ended", event.EventTypeRunRegistered, event.SourceMCP, one),
		mk("run-ended", event.EventTypeRunRetired, event.SourceMCP, ""),
	} {
		appendOrFail(ctx, t, owner, e)
	}

	if got := through(); got != 0 {
		t.Fatalf("the mark starts at %d, want 0", got)
	}
	same("nothing folded")

	folded, _, err := owner.FoldRunIndex(ctx)
	if err != nil {
		t.Fatalf("FoldRunIndex: %v", err)
	}
	if folded != 6 || through() != 6 {
		t.Fatalf("after the first fold: returned %d, mark %d, want 6 and 6", folded, through())
	}
	same("everything folded")

	// Since the fold: a run that speaks again after its withdrawal, a
	// straggler after a retirement, and a run the stored index has not seen.
	for _, e := range []event.Fields{
		mk("run-quiet", event.EventTypeToolCall, event.SourceMCP, ""),
		mk("run-ended", event.EventTypeToolCall, event.SourceMCP, ""),
		mk("run-new", event.EventTypeRunRegistered, event.SourceMCP, two),
		mk("run-alive", event.EventTypeRunExpired, event.SourceReaper, ""),
	} {
		appendOrFail(ctx, t, owner, e)
	}
	if got := through(); got != 6 {
		t.Fatalf("an append moved the mark to %d; only a fold moves it", got)
	}
	same("stored part and unfolded tail")

	if _, _, err := owner.FoldRunIndex(ctx); err != nil {
		t.Fatalf("FoldRunIndex: %v", err)
	}
	same("tail folded")
	before := runsAsText(t, s, runIndexCTE)
	if again, _, err := owner.FoldRunIndex(ctx); err != nil || again != 10 {
		t.Fatalf("a fold with nothing new = %d, %v, want 10 and no error", again, err)
	}
	if after := runsAsText(t, s, runIndexCTE); after != before {
		t.Error("a fold with nothing new changed the index")
	}
}

// API-043 (PROPOSED, ADR-0103): the list and the single-run read no longer
// parse every event. They read the stored index and the unfolded tail.
func TestAPI043TheRunReadsUseTheStoredIndex(t *testing.T) {
	for name, q := range map[string]string{"list": runsQuery(OrderDesc), "list ascending": runsQuery(OrderAsc), "run": runSQL} {
		if !strings.Contains(q, "innsegl.run_facts()") {
			t.Errorf("the %s query does not read innsegl.run_facts()", name)
		}
		if strings.Contains(q, "FROM innsegl.events\n     WHERE run_id IS NOT NULL") {
			t.Errorf("the %s query still parses every event of the ledger", name)
		}
	}
}

// API-044 (PROPOSED, ADR-0103): the dashboard's credential reads the stored
// index and cannot fold it or write it, with its transaction set writable so
// that the refusal is the grant's.
func TestAPI044TheReadOnlyRoleCannotFoldOrWriteTheRunIndex(t *testing.T) {
	_, _, readerDSN := migrated(t)
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, readerDSN)
	if err != nil {
		t.Fatalf("connect as %s: %v", ReadOnlyRole, err)
	}
	defer func() { _ = conn.Close(ctx) }()

	if _, err := conn.Exec(ctx, `SELECT count(*) FROM innsegl.run_facts()`); err != nil {
		t.Fatalf("the read-only role cannot read innsegl.run_facts(): %v", err)
	}
	for name, sql := range map[string]string{
		"fold the run index":      `SELECT innsegl.fold_run_index()`,
		"update the run index":    `UPDATE innsegl.run_index SET commits = 0`,
		"move the run index mark": `UPDATE innsegl.run_index_mark SET through = 0`,
	} {
		tx, err := conn.Begin(ctx)
		if err != nil {
			t.Fatalf("%s: begin: %v", name, err)
		}
		if _, serr := tx.Exec(ctx, "SET TRANSACTION READ WRITE"); serr != nil {
			t.Fatalf("%s: could not ask for a writable transaction: %v", name, serr)
		}
		_, err = tx.Exec(ctx, sql)
		discardError(tx.Rollback(ctx))
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != sqlStateInsufficientPrivilege {
			t.Errorf("%s: got %v, want a refusal by privilege (%s)", name, err, sqlStateInsufficientPrivilege)
		}
	}
}

// API-045 (PROPOSED, ADR-0103, ADR-0080): the stored index holds a
// repository as the chain carries it. A pseudonym is stored as the
// pseudonym and resolved at the read, so erasing a name erases it from the
// runs list too, with nothing folded again.
func TestAPI045TheStoredRunIndexNeverHoldsAResolvedName(t *testing.T) {
	owner, ownerDSN, readerDSN := migrated(t)
	ctx := t.Context()
	s, _ := readStore(t, readerDSN)

	r, err := identity.NewRepositories(identity.ModePseudonymous, strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	owner.UseRepositories(r)
	pnRun(ctx, t, owner, "run-kept-a", "github.com/innsegl/one", "main", true)
	pnRun(ctx, t, owner, "run-erased-b", "github.com/innsegl/gone", "main", false)
	if _, _, ferr := owner.FoldRunIndex(ctx); ferr != nil {
		t.Fatalf("FoldRunIndex: %v", ferr)
	}
	if got, want := runsAsText(t, s, runIndexCTE), runsAsText(t, s, derivedRunIndexCTE); got != want {
		t.Errorf("the stored index differs from the derived one\n got:\n%s\nwant:\n%s", got, want)
	}

	var stored []string
	if qerr := s.pool.QueryRow(ctx,
		`SELECT array_agg(r ORDER BY r) FROM innsegl.run_index, unnest(repos) AS r`).Scan(&stored); qerr != nil {
		t.Fatal(qerr)
	}
	if len(stored) != 2 {
		t.Fatalf("the index stores %v, want one value for each of the two runs", stored)
	}
	for _, v := range stored {
		if !event.IsPseudonym(v) {
			t.Errorf("the index stores %q; it must store what the chain carries, a pseudonym", v)
		}
	}

	reposOf := func(runID string) []string {
		t.Helper()
		page, lerr := s.ListRuns(ctx, RunFilter{Limit: 50})
		if lerr != nil {
			t.Fatal(lerr)
		}
		for _, run := range page.Runs {
			if run.RunID == runID {
				return run.Repos
			}
		}
		t.Fatalf("run %s is not listed", runID)
		return nil
	}
	if got := reposOf("run-erased-b"); len(got) != 1 || got[0] != "github.com/innsegl/gone" {
		t.Fatalf("before erasure the run lists %v, want its resolved name", got)
	}

	conn, err := pgx.Connect(ctx, ownerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if _, err := erasure.Repository(ctx, conn, "github.com/innsegl/gone", "test"); err != nil {
		t.Fatal(err)
	}
	if got := reposOf("run-erased-b"); len(got) != 1 || !event.IsPseudonym(got[0]) {
		t.Errorf("after erasure the run lists %v, want its pseudonym and nothing else", got)
	}
	if got := reposOf("run-kept-a"); len(got) != 1 || got[0] != "github.com/innsegl/one" {
		t.Errorf("a name that was not erased reads %v", got)
	}
}
