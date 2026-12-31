// SPDX-License-Identifier: Apache-2.0

/*
 * FE-181 (PROPOSED): the run beside the list shows its moments in order.
 *
 * Every moment is one the run's row already holds (#256's evidence for the
 * status), so the panel still reads nothing. A moment the row does not hold
 * is left out, never drawn empty.
 */

import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import { runSummary } from "./fixtures";
import { RunBeside } from "./RunBeside";

afterEach(cleanup);

const NOW = new Date("2026-08-31T09:00:00Z");
const moments = () =>
  within(screen.getByRole("list", { name: "Timeline" }))
    .getAllByRole("listitem")
    .map((item) => item.querySelector("[data-moment]")?.textContent);

describe("FE-181 the run panel's timeline", () => {
  it("lists an active run's start and its last record, oldest first", () => {
    render(<RunBeside run={runSummary()} onClose={() => {}} now={NOW} />);
    expect(moments()).toEqual(["Started", "Last recorded"]);
  });

  it("adds the withdrawal and the restore limit for a lapsed run", () => {
    render(
      <RunBeside
        run={runSummary({
          status: "lapsed",
          last_activity_at: "2026-08-29T22:10:11Z",
          withdrawn_at: "2026-08-30T04:00:00Z",
          restorable_until: "2026-09-29T04:00:00Z",
        })}
        onClose={() => {}}
        now={NOW}
      />,
    );
    expect(moments()).toEqual([
      "Started",
      "Last recorded",
      "Credential withdrawn",
      "Can be restored until",
    ]);
  });

  it("uses the last record that was not the reaper's, where the row has one", () => {
    render(
      <RunBeside
        run={runSummary({
          status: "lapsed",
          registered_at: "2026-08-29T21:00:00Z",
          last_activity_at: "2026-08-29T22:10:11Z",
          withdrawn_at: "2026-08-30T04:00:00Z",
        })}
        onClose={() => {}}
        now={NOW}
      />,
    );
    const list = screen.getByRole("list", { name: "Timeline" });
    const times = [...list.querySelectorAll("time")].map((t) => t.getAttribute("datetime"));
    expect(times).toEqual([
      "2026-08-29T21:00:00.000Z",
      "2026-08-29T22:10:11.000Z",
      "2026-08-30T04:00:00.000Z",
    ]);
  });

  it("gives every moment its exact UTC time", () => {
    render(<RunBeside run={runSummary()} onClose={() => {}} now={NOW} />);
    const list = screen.getByRole("list", { name: "Timeline" });
    expect(list).toHaveTextContent("2026-08-30 11:02:41 UTC");
  });

  it("no longer repeats the start and the last record among the facts", () => {
    render(<RunBeside run={runSummary()} onClose={() => {}} now={NOW} />);
    const terms = [...document.querySelectorAll("dt")].map((dt) => dt.textContent);
    expect(terms).not.toContain("Started");
    expect(terms).not.toContain("Last seen");
  });
});
