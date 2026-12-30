// SPDX-License-Identifier: Apache-2.0

package ledgerdb

import (
	"context"
	"fmt"
	"testing"
	"time"

	"innsegl.dev/innsegl/internal/api"
	"innsegl.dev/innsegl/internal/dockertest"
	"innsegl.dev/innsegl/internal/event"
	"innsegl.dev/innsegl/internal/ledger"
	"innsegl.dev/innsegl/test/deploy/deploytest"
)

// OPS-255 (PROPOSED for doc 07, ADR-0103) — the stored run index arrives on
// a deployment that is already running, by the step an update runs and
// nothing else.
//
// A fresh database proves nothing about an update. This one is provisioned
// as the release before was, with a core's connection left open and events
// on the chain. Then the shipped init step runs over it, as an update runs
// it. The connection that was open before must still append, must be able to
// fold, and the dashboard's credential must read every run that was recorded
// before the index existed.
func TestOPS255TheRunIndexArrivesOnARunningDeployment(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	pg, err := deploytest.StartLedger(ctx, t)
	skip, failure := dockertest.StartupOutcome(err)
	if pg != nil {
		defer pg.Stop()
	}
	switch deploytest.ContainerRequirement(pg != nil, skip, failure) {
	case deploytest.FailTest:
		t.Fatalf("the ledger's Postgres did not start on a machine that has Docker: %s", failure)
	case deploytest.SkipTest:
		t.Skipf("skipping OPS-255: %s. An update is rehearsed against a real Postgres.", skip)
	case deploytest.Proceed:
	}
	root := deploytest.RepoRoot(t)

	// ---- the release before: no migration 0026, no grant on the fold ------
	if stageErr := pg.CopyDeployScripts(ctx, root); stageErr != nil {
		t.Fatalf("staging the shipped deploy scripts: %v", stageErr)
	}
	if out, derr := dockertest.Docker(ctx, "exec", pg.Name, "sh", "-c",
		`set -e
		 rm /innsegl/migrations/0026_run_index.sql
		 grep -v -e run_index -e ADR-0103 -e 'that folds new events' /innsegl/init/appendonly.sql > /tmp/appendonly.sql
		 cat /tmp/appendonly.sql > /innsegl/init/appendonly.sql
		 ! grep -q run_index /innsegl/init/appendonly.sql`); derr != nil {
		t.Fatalf("staging the release before: %v\n%s", derr, out)
	}
	if out, initErr := pg.RunInit(ctx, "db-init.sh"); initErr != nil {
		t.Fatalf("db-init.sh of the release before failed: %v\n%s", initErr, out)
	}

	// The core of the release before, connected and left connected.
	core, err := ledger.Open(ctx, pg.AppenderDSN())
	if err != nil {
		t.Fatalf("the core of the release before could not open the ledger: %v", err)
	}
	defer core.Close()

	appended := 0
	record := func(runID, eventType string) {
		t.Helper()
		appended++
		f := event.Fields{
			event.FieldEventType:      eventType,
			event.FieldRunID:          runID,
			event.FieldSpiffeID:       "spiffe://innsegl.dev/agent/fix-ci/jira-1/" + runID,
			event.FieldSource:         event.SourceMCP,
			event.FieldIdempotencyKey: fmt.Sprintf("%s-%d", runID, appended),
		}
		switch eventType {
		case event.EventTypeRunRegistered:
			f[event.FieldAgentType], f[event.FieldTaskRef] = "fix-ci", "JIRA-1"
			f[event.FieldRepo], f[event.FieldBranch] = "example.org/team/one", "main"
		case event.EventTypeToolCall:
			f[event.FieldToolName] = "observe_tool_call"
		}
		if _, aerr := core.Append(ctx, f); aerr != nil {
			t.Fatalf("append %s for %s: %v", eventType, runID, aerr)
		}
	}
	record("run-before", event.EventTypeRunRegistered)
	record("run-before", event.EventTypeToolCall)
	record("run-before", event.EventTypeToolCall)

	if _, _, ferr := core.FoldRunIndex(ctx); ferr == nil {
		t.Fatal("the release before folded a run index it does not have; the fixture is not the release before")
	}

	// ---- the update: the shipped init step, over the running database -----
	if stageErr := pg.CopyDeployScripts(ctx, root); stageErr != nil {
		t.Fatalf("staging this release's deploy scripts: %v", stageErr)
	}
	out, initErr := pg.RunInit(ctx, "db-init.sh")
	if initErr != nil {
		t.Fatalf("db-init.sh of this release failed over a running database: %v\n%s", initErr, out)
	}

	// The connection that was open before the update still appends.
	record("run-before", event.EventTypeToolCall)
	record("run-after", event.EventTypeRunRegistered)

	// The dashboard's credential reads every run before anything is folded.
	reader, err := api.Open(ctx, pg.ReaderDSN())
	if err != nil {
		t.Fatalf("the dashboard's credential could not open the ledger after the update: %v", err)
	}
	defer reader.Close()
	listed := func(stage string) {
		t.Helper()
		page, lerr := reader.ListRuns(ctx, api.RunFilter{Limit: 50})
		if lerr != nil {
			t.Fatalf("%s: listing runs: %v", stage, lerr)
		}
		got := map[string]bool{}
		for _, r := range page.Runs {
			got[r.RunID] = true
		}
		if len(page.Runs) != 2 || !got["run-before"] || !got["run-after"] {
			t.Errorf("%s: the runs list holds %v, want run-before and run-after", stage, got)
		}
	}
	listed("after the update, nothing folded")

	// And the same connection folds, with the grant the update gave its role.
	through, busy, ferr := core.FoldRunIndex(ctx)
	if ferr != nil || busy || through != int64(appended) {
		t.Fatalf("the fold after the update = %d, busy %v, %v; want %d, false, nil", through, busy, ferr, appended)
	}
	listed("after the first fold")
}
