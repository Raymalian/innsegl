// SPDX-License-Identifier: Apache-2.0

/*
 * FE-180 (PROPOSED): the Runs list is narrowed by status with one click, and
 * each status says how many runs it holds.
 *
 * The statuses are links, so a narrowed list is still an address (doc 06 §7).
 * The figures are the server's own counts for the whole ledger: they are
 * shown only while no other filter narrows the list, because beside a
 * repository filter they would count runs the list does not hold.
 */

import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import type { RunPage } from "./api";
import { runPage } from "./fixtures";
import { RunsView, type StatusCounts } from "./RunsView";

afterEach(cleanup);
beforeEach(() => window.history.replaceState(null, "", "/runs"));

const COUNTS: StatusCounts = { working: 3, idle: 2, lapsed: 7, abandoned: 40, retired: 1200 };

const here = (): string => `${window.location.pathname}${window.location.search}`;

async function view(counts?: () => Promise<StatusCounts>) {
  const requests: string[] = [];
  const source = (request: string): Promise<RunPage> => {
    requests.push(request);
    return Promise.resolve(runPage());
  };
  render(<RunsView source={source} counts={counts ?? (() => Promise.resolve(COUNTS))} />);
  await screen.findByRole("table");
  return { requests };
}

const tabs = () => screen.getByRole("navigation", { name: "Status" });
const tab = (name: RegExp) => within(tabs()).getByRole("link", { name });

describe("FE-180 status tabs on Runs", () => {
  it("offers every status as a link, All first", async () => {
    await view();
    const names = within(tabs())
      .getAllByRole("link")
      .map((link) => link.querySelector("[data-tab-label]")?.textContent);
    expect(names).toEqual(["All", "Active", "Idle", "Lapsed", "Abandoned", "Retired"]);
  });

  it("marks the status the address names", async () => {
    window.history.replaceState(null, "", "/runs?status=lapsed");
    await view();
    expect(tab(/^Lapsed/)).toHaveAttribute("aria-current", "page");
    expect(tab(/^All/)).not.toHaveAttribute("aria-current");
  });

  it("marks All when the address names no status", async () => {
    await view();
    expect(tab(/^All/)).toHaveAttribute("aria-current", "page");
  });

  it("narrows by one click, keeps the other filters and drops the cursor", async () => {
    window.history.replaceState(null, "", "/runs?repo=innsegl.dev%2Fcore&cursor=4102");
    const { requests } = await view();
    fireEvent.click(tab(/^Idle/));
    await waitFor(() => expect(here()).toContain("activity=idle"));
    const q = new URL(here(), "http://dashboard.invalid").searchParams;
    expect(q.get("status")).toBe("active");
    expect(q.get("repo")).toBe("innsegl.dev/core");
    expect(q.get("cursor")).toBeNull();
    await waitFor(() => expect(requests.at(-1)).toContain("activity=idle"));
  });

  it("says how many runs each status holds, and the sum for All", async () => {
    await view();
    await waitFor(() => expect(tab(/^Active/)).toHaveTextContent("3"));
    expect(tab(/^Idle/)).toHaveTextContent("2");
    expect(tab(/^Lapsed/)).toHaveTextContent("7");
    expect(tab(/^Abandoned/)).toHaveTextContent("40");
    expect(tab(/^Retired/)).toHaveTextContent("1,200");
    expect(tab(/^All/)).toHaveTextContent("1,252");
  });

  it("shows no figures while another filter narrows the list", async () => {
    window.history.replaceState(null, "", "/runs?repo=innsegl.dev%2Fcore");
    await view();
    await screen.findByRole("table");
    expect(tabs().querySelector("[data-tab-count]")).toBeNull();
  });

  it("still narrows when the counts cannot be read", async () => {
    await view(() => Promise.reject(new Error("down")));
    expect(tabs().querySelector("[data-tab-count]")).toBeNull();
    expect(tab(/^Retired/)).toHaveAttribute("href", "/runs?status=retired");
  });

  it("offers Active or idle only to a link that asked for both", async () => {
    window.history.replaceState(null, "", "/runs?status=active");
    await view();
    expect(tab(/^Active or idle/)).toHaveAttribute("aria-current", "page");
    expect(tab(/^Active or idle/)).toHaveTextContent("5");
  });

  it("is the only status control: the filter form has none", async () => {
    await view();
    expect(screen.queryByRole("combobox", { name: "Status" })).toBeNull();
  });
});
