// SPDX-License-Identifier: Apache-2.0

/*
 * The Runs list, narrowed by status in one click: FE-180.
 *
 * Each status is a link, so a narrowed list is still an address a reader can
 * copy (doc 06 §7). Picking one keeps every other filter and drops the
 * cursor, which is a position in the set the old filters described.
 *
 * The figures are the server's counts for the whole ledger. They are shown
 * only while nothing else narrows the list: beside a repository or a date
 * they would count runs the list does not hold.
 */

import type { MouseEvent } from "react";

import { navigate } from "../../app/router";
import type { RunActivity, RunStatus, RunsFilters } from "../../app/routes";
import { strings as common } from "../../components/common";

import { runsLinkPath, type StatusCounts } from "./api";
import { strings } from "./strings";
import { statusTab, statusTabCount, statusTabs } from "./styles";

interface Choice {
  readonly key: string;
  readonly label: string;
  readonly status: RunStatus | "";
  readonly activity: RunActivity | "";
  readonly count: (counts: StatusCounts) => number;
}

const working = (c: StatusCounts) => c.working;
const idle = (c: StatusCounts) => c.idle;

const ALL: Choice = {
  key: "all",
  label: strings.labels.tabs.all,
  status: "",
  activity: "",
  count: (c) => c.working + c.idle + c.lapsed + c.abandoned + c.retired,
};
/** Both halves of the active state: offered only to a link that asked for it. */
const ACTIVE_OR_IDLE: Choice = {
  key: "active",
  label: strings.labels.tabs.activeOrIdle,
  status: "active",
  activity: "",
  count: (c) => c.working + c.idle,
};
const CHOICES: readonly Choice[] = [
  ALL,
  { key: "working", label: common.status.active.label, status: "active", activity: "working", count: working },
  { key: "idle", label: common.idle.label, status: "active", activity: "idle", count: idle },
  { key: "lapsed", label: common.status.lapsed.label, status: "lapsed", activity: "", count: (c) => c.lapsed },
  { key: "abandoned", label: common.status.abandoned.label, status: "abandoned", activity: "", count: (c) => c.abandoned },
  { key: "retired", label: common.status.retired.label, status: "retired", activity: "", count: (c) => c.retired },
];

/** Whether anything besides the status narrows the list. */
function narrowed(filters: RunsFilters): boolean {
  return [filters.repo, filters.agentType, filters.search, filters.from, filters.to].some(
    (value) => value !== "",
  );
}

/** A plain left click navigates in place; any other belongs to the browser. */
function follow(event: MouseEvent<HTMLAnchorElement>, href: string): void {
  if (event.button !== 0) return;
  if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  event.preventDefault();
  navigate(href);
}

export interface StatusTabsProps {
  readonly filters: RunsFilters;
  /** Absent until read, and when the read failed: the tabs still narrow. */
  readonly counts?: StatusCounts;
}

export function StatusTabs({ filters, counts }: StatusTabsProps) {
  const activity = filters.status === "active" ? (filters.activity ?? "") : "";
  const bothAsked = filters.status === "active" && activity === "";
  const choices = bothAsked ? [ALL, ACTIVE_OR_IDLE, ...CHOICES.slice(1)] : CHOICES;
  const figures = narrowed(filters) ? undefined : counts;

  return (
    <nav aria-label={strings.labels.tabs.region} className={statusTabs}>
      {choices.map((choice) => {
        const current = choice.status === filters.status && choice.activity === activity;
        const href = runsLinkPath({
          ...filters,
          status: choice.status,
          activity: choice.activity,
          cursor: "",
        });
        return (
          /* Not the shell's Link: that marks a link current by its address,
           * and a tab stays the current one on every page of its list. */
          <a
            key={choice.key}
            href={href}
            className={statusTab}
            onClick={(event) => follow(event, href)}
            /* Last, so the markup is the same whether the tab was current
             * from the start or became so (FE-010 compares the two). */
            aria-current={current ? "page" : undefined}
          >
            <span data-tab-label="">{choice.label}</span>
            {figures === undefined ? null : (
              <span data-tab-count="" className={statusTabCount}>
                {choice.count(figures).toLocaleString("en-US")}
              </span>
            )}
          </a>
        );
      })}
    </nav>
  );
}
