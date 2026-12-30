// SPDX-License-Identifier: Apache-2.0

/*
 * FE-173 (PROPOSED for doc 07, #849): the overview shows each read when it
 * arrives, and asks for each once.
 *
 * Measured on a deployment on 2026-12-30: the counts answered in 0.6 s and the
 * two runs reads in 7 s each, and the page showed nothing until all three had
 * answered. The header's heartbeat ran the same three reads again, plus the
 * live pass rate, to show one field of the first.
 */

import { act, render, screen } from "@testing-library/react";

import { OverviewHeartbeat, OverviewView } from "./OverviewView";

const NOW = new Date("2026-08-30T14:44:05Z");

const OVERVIEW = {
  active_runs: 7,
  retired_runs: 41,
  lapsed_runs: 2,
  abandoned_runs: 0,
  restore_horizon_seconds: 30 * 24 * 60 * 60,
  commits_recorded: 1284,
  open_alerts: 0,
  anchor: { present: false },
  data_as_of: "2026-08-30T14:44:05Z",
};

const RUN = {
  run_id: "01J9Z3K8Q2W4E6R8T0Y2U4I6O8",
  spiffe_id: "spiffe://example.org/agent/claude-code/run/01J9Z3K8Q2W4E6R8T0Y2U4I6O8",
  agent_type: "claude-code",
  task_ref: "a task",
  status: "active",
  repos: [],
  commits: 3,
  chain_position: 10,
  registered_at: "2026-08-30T14:00:00Z",
  last_event_at: "2026-08-30T14:40:00Z",
};

function ok(body: unknown): Response {
  return { ok: true, status: 200, json: async () => body } as unknown as Response;
}

let asked: string[] = [];
let answerRuns: Array<() => void> = [];

/** The counts answer at once; every runs read waits until it is released. */
function slowRunsApi() {
  asked = [];
  answerRuns = [];
  vi.stubGlobal(
    "fetch",
    vi.fn((input: unknown) => {
      const url = String(input);
      asked.push(url);
      if (!url.includes("/runs")) {
        return Promise.resolve(url.includes("/overview") ? ok(OVERVIEW) : ok({}));
      }
      return new Promise<Response>((resolve) => {
        const body = url.includes("from=")
          ? { runs: [], total: 12, limit: 1 }
          : { runs: [RUN], total: 1, limit: 10 };
        answerRuns.push(() => resolve(ok(body)));
      });
    }),
  );
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("FE-173 the overview's reads arrive apart", () => {
  it("shows the counts while the runs reads are still out", async () => {
    slowRunsApi();
    render(<OverviewView now={NOW} />);
    expect(await screen.findByTestId("metric-active-agents")).toHaveTextContent("7");

    // Still out: said as that, never as a failed read and never as a zero.
    const today = screen.getByTestId("metric-runs-today");
    expect(today).toHaveTextContent(/counting/i);
    expect(today).not.toHaveTextContent(/not counted/i);
    expect(today.textContent).not.toMatch(/\b0\b/);
    expect(screen.getByRole("region", { name: "Recent runs" })).toHaveTextContent(/loading the recent runs/i);
  });

  it("fills each in when it answers", async () => {
    slowRunsApi();
    render(<OverviewView now={NOW} />);
    await screen.findByTestId("metric-active-agents");
    await act(async () => {
      answerRuns.forEach((answer) => answer());
    });
    expect(await screen.findByText("12")).toBeInTheDocument();
    expect(screen.getByTestId("metric-runs-today")).not.toHaveTextContent(/counting/i);
    expect(screen.getByRole("region", { name: "Recent runs" })).not.toHaveTextContent(/loading the recent runs/i);
    expect(screen.getByRole("region", { name: "Recent runs" })).toHaveTextContent("claude-code");
  });

  it("the header's heartbeat asks for the counts and nothing else", async () => {
    slowRunsApi();
    render(<OverviewHeartbeat now={NOW} />);
    await screen.findByTestId("overview-heartbeat");
    await act(async () => {
      await Promise.resolve();
    });
    expect(asked).toEqual(["/api/v1/overview"]);
  });
});
