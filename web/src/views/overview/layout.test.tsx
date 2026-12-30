// SPDX-License-Identifier: Apache-2.0

/*
 * FE-175 (PROPOSED for doc 07, #855): the overview's layout.
 *
 * The page was four small cards with small-caps labels, a one-line strip
 * for the pass rate, an unboxed list of anchoring facts and a table. It is
 * now cards a reader can scan: the pass rate is a card with the one action
 * the page offers, labels are plain words, the anchoring material is a card,
 * and the recent runs lead to all of them.
 */

import { render, screen, within } from "@testing-library/react";

import { Overview } from "./Overview";
import type { OverviewData, RunSummary } from "./types";

const NOW = new Date("2026-08-30T14:44:05Z");

const DATA: OverviewData = {
  active_runs: 7,
  retired_runs: 41,
  lapsed_runs: 2,
  abandoned_runs: 0,
  restore_horizon_seconds: 30 * 24 * 60 * 60,
  commits_recorded: 1284,
  open_alerts: 3,
  anchor: {
    present: true,
    segment_id: "sha256:9f2c1d3e4a5b6c7d8e9f0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f",
    first_position: 8001,
    last_position: 8421,
    sealed_at: "2026-08-30T14:41:05Z",
    anchored: true,
    rekor_log_index: 82914,
  },
  data_as_of: "2026-08-30T14:44:05Z",
};

const RUN: RunSummary = {
  run_id: "run-42",
  spiffe_id: "spiffe://innsegl.dev/agent/fix-ci/jira-118/run-42",
  agent_type: "fix-ci",
  task_ref: "JIRA-118",
  status: "active",
  repos: ["github.com/acme/api"],
  commits: 3,
  chain_position: 8402,
  registered_at: "2026-08-30T14:10:05Z",
  last_event_at: "2026-08-30T14:40:05Z",
};

function view() {
  return render(<Overview data={DATA} now={NOW} apiBase="/api/v1" recentRuns={[RUN]} />);
}

describe("FE-175 the overview's layout", () => {
  it("makes the pass rate a card with its own heading and a full-size action", () => {
    view();
    const card = screen.getByTestId("metric-pass-rate");
    expect(card.tagName).toBe("ARTICLE");
    expect(within(card).getByRole("heading", { level: 2 })).toHaveTextContent("Verification pass rate");
    const action = within(card).getByRole("link", { name: "Verify a commit" });
    expect(action.className).toContain("min-h-[2.75rem]");
    expect(screen.getByRole("region", { name: /system metrics/i })).not.toContainElement(card);
  });

  it("labels each card in plain words, not small capitals", () => {
    view();
    for (const id of ["active-agents", "runs-today", "commits", "open-alerts", "pass-rate"]) {
      const label = within(screen.getByTestId(`metric-${id}`)).getByRole("heading", { level: 2 });
      expect(label.className, id).not.toContain("uppercase");
      expect(label.className, id).not.toContain("text-micro");
    }
  });

  it("boxes the anchoring material as one named section", () => {
    view();
    const anchoring = screen.getByRole("region", { name: "Anchoring" });
    expect(anchoring).toContainElement(screen.getByTestId("anchoring-sentence"));
    expect(anchoring.className).toContain("rounded-md");
    expect(anchoring).toHaveTextContent("82914");
  });

  it("leads from the recent runs to all of them", () => {
    view();
    const recent = screen.getByRole("region", { name: "Recent runs" });
    const all = within(recent).getByRole("link", { name: "All runs" });
    expect(all).toHaveAttribute("href", "/runs");
    expect(all.className).toContain("min-h-[2.75rem]");
  });
});
