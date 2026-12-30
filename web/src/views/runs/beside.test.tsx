// SPDX-License-Identifier: Apache-2.0

/*
 * FE-177 (PROPOSED for doc 07, #855): a run opens beside the list.
 *
 * Picking a run used to mean leaving the list for the run's page and coming
 * back. A row can now be opened beside the list: what the row already holds,
 * the run's identity to copy, and the way to the full run. It reads nothing
 * new from the server and asserts nothing the list did not.
 */

import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import type { RunPage } from "./api";
import { runPage, threeRuns } from "./fixtures";
import { RunsView } from "./RunsView";

afterEach(cleanup);
beforeEach(() => window.history.replaceState(null, "", "/runs"));

const RUNS = threeRuns();
const FIRST = RUNS[0]!;
const SECOND = RUNS[1]!;

async function view() {
  let reads = 0;
  const source = (): Promise<RunPage> => {
    reads += 1;
    return Promise.resolve(runPage({ runs: RUNS, total: RUNS.length }));
  };
  render(<RunsView source={source} />);
  await screen.findByRole("table");
  return { reads: () => reads };
}

const opener = (task: string) => screen.getByRole("button", { name: `Open ${task} beside the list` });
const panel = () => screen.queryByRole("complementary", { name: /^Run / });

describe("FE-177 a run opens beside the list", () => {
  it("shows nothing beside the list until a run is picked", async () => {
    await view();
    expect(panel()).toBeNull();
    expect(opener(FIRST.task_ref)).toHaveAttribute("aria-expanded", "false");
  });

  it("opens the picked run with what its row holds, and reads nothing new", async () => {
    const { reads } = await view();
    const before = reads();
    fireEvent.click(opener(FIRST.task_ref));
    const beside = panel()!;
    expect(beside).toHaveAccessibleName(`Run ${FIRST.task_ref}`);
    expect(within(beside).getByRole("heading", { level: 2 })).toHaveTextContent(
      `${FIRST.agent_type} on ${FIRST.task_ref}`,
    );
    expect(beside).toHaveTextContent(FIRST.spiffe_id);
    expect(beside).toHaveTextContent(String(FIRST.chain_position));
    expect(within(beside).getByRole("link", { name: "Open the full run" })).toHaveAttribute(
      "href",
      `/runs/${FIRST.run_id}`,
    );
    expect(reads()).toBe(before);
  });

  it("marks the open row, and moves focus into the panel", async () => {
    await view();
    fireEvent.click(opener(FIRST.task_ref));
    expect(opener(FIRST.task_ref)).toHaveAttribute("aria-expanded", "true");
    expect(opener(FIRST.task_ref).closest("tr")).toHaveAttribute("data-open", "true");
    expect(opener(SECOND.task_ref).closest("tr")).not.toHaveAttribute("data-open");
    expect(within(panel()!).getByRole("heading", { level: 2 })).toHaveFocus();
  });

  it("swaps to another run when another is picked", async () => {
    await view();
    fireEvent.click(opener(FIRST.task_ref));
    fireEvent.click(opener(SECOND.task_ref));
    expect(panel()).toHaveAccessibleName(`Run ${SECOND.task_ref}`);
    expect(screen.getAllByRole("complementary", { name: /^Run / })).toHaveLength(1);
  });

  it.each(["button", "Escape"])("closes by %s and gives focus back to the row", async (how) => {
    await view();
    fireEvent.click(opener(FIRST.task_ref));
    if (how === "button") fireEvent.click(within(panel()!).getByRole("button", { name: "Close" }));
    else fireEvent.keyDown(panel()!, { key: "Escape" });
    expect(panel()).toBeNull();
    expect(opener(FIRST.task_ref)).toHaveFocus();
  });

  it("asserts no verification verdict of its own", async () => {
    await view();
    fireEvent.click(opener(FIRST.task_ref));
    expect(panel()!.querySelector("[data-verification-state]")).toBeNull();
  });
});
