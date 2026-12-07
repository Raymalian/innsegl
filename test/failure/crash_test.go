// SPDX-License-Identifier: Apache-2.0

//go:build destructive

package failure

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"innsegl.dev/innsegl/internal/event"
	"innsegl.dev/innsegl/internal/identity"
	"innsegl.dev/innsegl/internal/ledger"
	"innsegl.dev/innsegl/internal/mcp"
	"innsegl.dev/innsegl/internal/rundir"
	"innsegl.dev/innsegl/internal/spire"
)

// MCP-011 — doc 07: "kill -9 the server at fuzzed points during each tool;
// restart; replay same request → Original result returned; no duplicate
// identity/event/commit; invariants hold post-reconcile" (IP §6.6).
//
// WHAT "REPLAY RETURNS THE ORIGINAL RESULT" MEANS PER TOOL, AND WHY IT IS NOT
// ONE SENTENCE
func (c *campaign) verifyChain(t *testing.T) {
	records := c.chain(t)
	c.verifyChainNow(t, records)
	t.Logf("the chain walks clean from the genesis constant to its stored head over %d events, "+
		"after %d SIGKILLs (seed %d)", len(records), c.kills(), c.seed)
}

// entryCensus asks the SPIRE datastore itself — through the container-private
// admin socket, which sees every entry — what the campaign left behind.
//
// SPI-006's standard: the assertion is over the WHOLE entry set and not only
// the runs this file remembers, so an identity minted by any path, under any
// name, at any kill point shows up as a difference.
func (c *campaign) entryCensus(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	after, err := c.stack.allEntrySPIFFEIDs(ctx)
	if err != nil {
		t.Fatalf("reading the SPIRE datastore after the campaign: %v", err)
	}

	c.mu.Lock()
	live := slices.Clone(c.expectLive)
	c.mu.Unlock()

	for _, id := range live {
		if n := count(after, id); n != 1 {
			t.Errorf("SPIRE holds %d entries for %s, want exactly 1. IP §1 allows one identity "+
				"per run and IP §6.6 forbids a crash producing a second. (seed %d)", n, id, c.seed)
		}
	}
	expected := append(slices.Clone(c.entriesAtStart), live...)
	for _, id := range after {
		if count(expected, id) < count(after, id) {
			t.Errorf("SPIRE holds an entry for %s that the campaign never asked for. It was not "+
				"in the datastore before the campaign and no tool call this test made returned it. "+
				"(seed %d)", id, c.seed)
		}
	}
	t.Logf("the SPIRE datastore held %d entries before the campaign and %d after; %d live runs "+
		"were created in between (seed %d)",
		len(c.entriesAtStart), len(after), len(live), c.seed)
}

func (c *campaign) reconcileEntries(t *testing.T, entries spire.EntrySource) {
	t.Helper()
	r, err := spire.NewReconciler(spire.ReconcilerConfig{
		Entries:  entries,
		Ledger:   c.store,
		Appender: c.store,
		Alert: func(_ context.Context, d spire.Drift) {
			t.Errorf("the reconciler raised drift the closed schema cannot record: %+v. "+
				"That is an identity in the agent subtree the chain has never heard of, which "+
				"is exactly what IP §6.6 forbids a crash from producing. (seed %d)", d, c.seed)
		},
		Observe: func(spire.Result, error) {},
	})
	if err != nil {
		t.Fatalf("spire.NewReconciler: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	res, err := r.Reconcile(ctx)
	if err != nil {
		t.Fatalf("reconciling after the campaign: %v", err)
	}
	if len(res.Drifts) != 0 {
		t.Fatalf("the reconciler found %d disagreements between SPIRE and the chain after "+
			"%d SIGKILLs: %+v. IP §6.6: kill -9 at arbitrary points must never violate I1–I6 "+
			"after restart + reconciliation. (seed %d)", len(res.Drifts), c.kills(), res.Drifts, c.seed)
	}
	if len(res.Appended) != 0 {
		t.Fatalf("the reconciler recorded %d drift alerts: %v (seed %d)", len(res.Appended), res.Appended, c.seed)
	}
	if res.ActiveRuns == 0 || res.SPIREEntries == 0 {
		t.Fatalf("the reconciler compared %d active runs against %d SPIRE entries; a comparison "+
			"with nothing on one side agrees for free and proves nothing (seed %d)",
			res.ActiveRuns, res.SPIREEntries, c.seed)
	}
	t.Logf("the reconciler compared %d SPIRE entries against %d active runs out of %d ever "+
		"registered, and found no drift", res.SPIREEntries, res.ActiveRuns, res.LedgerRuns)
	// The chain must still verify after the reconciler has had its look: it is
	// an appender, and a cycle that wrote nothing must have left the tip alone.
	c.verifyChainNow(t, c.chain(t))
}

func count(xs []string, want string) int {
	n := 0
	for _, x := range xs {
		if x == want {
			n++
		}
	}
	return n
}

func (c *campaign) verifyChainNow(t *testing.T, records []event.Fields) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	head, err := c.store.Head(ctx)
	if err != nil {
		t.Fatalf("ledger Head: %v", err)
	}
	if err := ledger.VerifyTip(records, head); err != nil {
		t.Fatalf("the chain does not verify after a crash and replay: %v. "+
			"I4 and I6: the hash chain is append-only and every event links to the one before it. "+
			"(seed %d)", err, c.seed)
	}
}

// The sensitivity control for MCP-011's headline assertion.
//
// WHY THIS TEST EXISTS. The campaign above asserts that a replay after a crash
// returns byte for byte what the idempotency store recorded. That assertion is
// worthless if it would also pass when the store held nothing — if the two
// sides happened to agree for some reason other than the store. So this case
// takes the recorded reply AWAY and shows the comparison changing its answer.
//
// The removal is a supported operation, not a hack: ADR-0017 §7 makes the
// table prunable and its Consequences state the effect exactly — "Pruning a
// completed row re-opens its key to execution. The retention window an
// operator chooses is therefore the replay window they are willing to serve
// … The ledger's own UNIQUE key remains the backstop against a second event
// whatever is pruned here."
//
// Both halves of that sentence are asserted here. The reply changes, which is
// what makes the campaign's comparison a measurement. And the identity does
// NOT: the run id is derived (ADR-0017 §5), so the re-execution asks SPIRE for
// the entry that already exists and adopts it, and the ledger's UNIQUE
// idempotency_key returns the original event rather than writing a second
// (LED-008). This is the only place in this suite where register_agent's
// "adopt the entry an earlier execution created" branch is reached without a
// crash.
func TestMCP011PruningTheRecordedReplyReopensTheKeyAndStillMintsOneIdentity(t *testing.T) {
	c := requireCrashDependencies(t)
	key := c.name("prune")
	runs, err := rundir.New(rundir.Config{Events: c.store})
	if err != nil {
		t.Fatal(err)
	}
	pseudonyms, err := identity.New(identity.ModeLiteral, "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	restore, err := mcp.ConfigureRegisterAgent(mcp.RegisterAgentConfig{
		Runs: runs, Identities: c.admin, Ledger: c.store, Idempotency: c.idem,
		ParentID: c.stack.parentID, Pseudonyms: pseudonyms,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restore)
	input := mcp.GatewayRegistration{
		AgentType: crashAgentType, TaskID: crashTaskID, IdempotencyKey: key, Repo: v2Repo, Branch: v2Branch,
	}
	register := func() mcp.GatewayRegisteredRun {
		t.Helper()
		out, regErr := mcp.RegisterRunForGateway(t.Context(), input)
		if regErr != nil {
			t.Fatal(regErr)
		}
		return out
	}
	before := register()
	if before.RunID == "" || before.SPIFFEID == "" || before.ExpiresAt == "" {
		t.Fatalf("register_agent returned %+v; IP §4 requires all three members", before)
	}
	c.live(before.SPIFFEID)

	rec, found := c.idemRecord(t, key)
	if !found || rec.Status != crashCompleted {
		t.Fatalf("the idempotency store holds %+v for key %q; a completed reply was expected "+
			"before it can be taken away", rec, key)
	}

	// The control's positive half: while the reply IS recorded, a repeat is
	// answered from it.
	now = now.Add(time.Minute)
	if replay := register(); replay != before {
		t.Fatalf("replay changed the original reply: got %+v, want %+v", replay, before)
	}
	var stored registerReply
	if decodeErr := json.Unmarshal(rec.Response, &stored); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if stored.RunID != before.RunID || stored.SPIFFEID != before.SPIFFEID || stored.ExpiresAt != before.ExpiresAt {
		t.Fatalf("recorded reply did not match the registration: %+v", stored)
	}

	c.pruneIdempotency(t, key)
	after := register()
	if after.ExpiresAt == before.ExpiresAt {
		t.Fatalf("the re-execution reported the same expires_at %q; it was expected to read a "+
			"fresh TTL off the entry it adopted", after.ExpiresAt)
	}

	// (2) And the invariants hold anyway — which is ADR-0017's own claim about
	//     what the layer below is for.
	if after.RunID != before.RunID || after.SPIFFEID != before.SPIFFEID {
		t.Fatalf("the re-execution named run %q / %q; the first execution named %q / %q. "+
			"The run id is derived so that a second execution asks SPIRE for the identity that "+
			"already exists (ADR-0017 §5).", after.RunID, after.SPIFFEID, before.RunID, before.SPIFFEID)
	}
	records := c.chain(t)
	if n := countEvents(records, event.EventTypeRunRegistered, before.RunID); n != 1 {
		t.Fatalf("the chain holds %d `run_registered` events for run %q after the key was "+
			"re-opened, want exactly 1 (LED-008 is the backstop ADR-0017 names)", n, before.RunID)
	}
	if n := countKeyed(records, key); n != 1 {
		t.Fatalf("%d events carry idempotency_key %q, want exactly 1", n, key)
	}
	c.entryCensus(t)
	c.verifyChainNow(t, records)
	t.Logf("pruning changed the registration expiry from %s to %s while preserving one event and one SPIRE entry for %s",
		before.ExpiresAt, after.ExpiresAt, before.RunID)
}
