// SPDX-License-Identifier: Apache-2.0

package api

import "testing"

// TestRunIndexRollupIsComputedOnce. Postgres estimates one row for a
// filtered side, picks a nested loop, and re-runs an inlined aggregate once
// per run. Measured on a 47k-event ledger with 687 runs in a 30-day window:
// 4.7 s for one page of the repository view, and 0.17 s with the rollup
// materialized and hash-joined. Since ADR-0103 the rollup is `facts`, the
// stored index merged with the unfolded tail, and the same holds for it.
func TestRunIndexRollupIsComputedOnce(t *testing.T) {
	for _, order := range []string{OrderDesc, OrderAsc} {
		if !contains(runsQuery(order), "facts AS MATERIALIZED (") {
			t.Errorf("the %s runs query inlines `facts`; the planner re-aggregates every event per run", order)
		}
	}
	if !contains(runSQL, "facts AS MATERIALIZED (") {
		t.Error("the run query inlines `facts`")
	}
}
