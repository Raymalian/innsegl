// SPDX-License-Identifier: Apache-2.0

/*
 * FE-178 (PROPOSED for doc 07): an alert says where it happened.
 *
 * The alert page named a run by its id and nothing else. To learn which
 * repository, agent and task the alert was about, the reader had to open the
 * run. The page now reads the run and says so in its own rows. The alert
 * never waits for that read, and a read that fails says so in the rows
 * instead of leaving them out (doc 06 P2).
 */

import { render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { RunSummary } from "../overview/types";
import { AlertDetail, type AlertRun } from "./AlertDetail";
import { AlertDetailView } from "./AlertDetailView";
import { DRIFT, NOW } from "./fixtures";

const RUN: RunSummary = {
  run_id: DRIFT.run_id ?? "",
  spiffe_id: "spiffe://innsegl.dev/agent/fix-ci/jira-118/run-42",
  agent_type: "fix-ci",
  task_ref: "JIRA-118",
  status: "lapsed",
  repos: ["github.com/acme/api", "github.com/acme/web"],
  commits: 3,
  chain_position: 8402,
  registered_at: "2026-08-30T14:10:05Z",
  last_event_at: "2026-08-30T14:40:05Z",
};

function view(run?: AlertRun) {
  return render(
    <AlertDetail alert={DRIFT} apiBase="/api/v1" now={NOW} {...(run === undefined ? {} : { run })} />,
  );
}

function valueOf(label: string): HTMLElement {
  const term = screen.getByText(label, { selector: "dt" });
  return term.nextElementSibling as HTMLElement;
}

describe("FE-178 an alert says where it happened", () => {
  it("names the repositories, each linked to its page, and the agent and task", () => {
    view({ state: "read", run: RUN });
    const repos = valueOf("Repository");
    expect(repos.querySelector('a[href="/repos/github.com%2Facme%2Fapi"]')).toHaveTextContent("github.com/acme/api");
    expect(repos).toHaveTextContent("github.com/acme/web");
    expect(valueOf("Agent")).toHaveTextContent("fix-ci");
    expect(valueOf("Task")).toHaveTextContent("JIRA-118");
  });

  it("says a run touched no repository, in words", () => {
    view({ state: "read", run: { ...RUN, repos: [] } });
    expect(valueOf("Repository")).toHaveTextContent("None recorded for this run");
  });

  it("holds the rows while the run is being read, and shows the alert meanwhile", () => {
    view({ state: "pending" });
    expect(valueOf("Repository")).toHaveTextContent("Reading the run");
    expect(screen.getByRole("heading", { level: 1 })).toBeInTheDocument();
  });

  it("says the run could not be read, and never leaves the rows out", () => {
    view({ state: "failed" });
    for (const label of ["Repository", "Agent", "Task"]) {
      expect(valueOf(label), label).toHaveTextContent("Could not be read");
    }
  });

  it("adds no such rows when nothing was read for it", () => {
    view();
    expect(screen.queryByText("Repository", { selector: "dt" })).toBeNull();
  });

  it("labels every row in plain words, not small capitals", () => {
    view({ state: "read", run: RUN });
    for (const term of document.querySelectorAll("dt")) {
      expect(term.className, term.textContent ?? "").not.toContain("uppercase");
    }
  });
});

function feedHolds() {
  vi.stubGlobal(
    "fetch",
    vi.fn(() =>
      Promise.resolve({
        ok: true,
        status: 200,
        json: async () => ({ alerts: [DRIFT], total: 1, limit: 200, data_as_of: "" }),
      } as unknown as Response),
    ),
  );
}

describe("FE-178 the alert page reads the run itself", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("reads the run the alert names and shows where it happened", async () => {
    feedHolds();
    const asked: string[] = [];
    render(
      <AlertDetailView
        route={{ view: "alert", eventId: DRIFT.event_id }}
        now={NOW}
        fetchRun={(runId) => {
          asked.push(runId);
          return Promise.resolve({ ...RUN, data_as_of: "2026-08-30T14:44:05Z" });
        }}
      />,
    );
    await waitFor(() => expect(valueOf("Agent")).toHaveTextContent("fix-ci"));
    expect(asked).toEqual([DRIFT.run_id]);
  });

  it("still shows the alert when the run cannot be read", async () => {
    feedHolds();
    render(
      <AlertDetailView
        route={{ view: "alert", eventId: DRIFT.event_id }}
        now={NOW}
        fetchRun={() => Promise.reject(new Error("503 Service Unavailable"))}
      />,
    );
    await waitFor(() => expect(valueOf("Repository")).toHaveTextContent("Could not be read"));
    expect(screen.getByRole("heading", { level: 1 })).toBeInTheDocument();
  });
});
