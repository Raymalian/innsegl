// SPDX-License-Identifier: Apache-2.0

/*
 * What the overview reads, and from where — doc 06 §7.
 *
 *   "Read-only API consumer. The frontend talks to a query API over the hot
 *    tier plus live Fulcio/Rekor checks; it holds no credentials capable of
 *    writing anywhere."
 *
 * Three GETs, all of them `internal/api`'s, none of them a verification:
 *
 *   GET /api/v1/overview                        the counts and the anchor
 *   GET /api/v1/runs?from=<midnight UTC>&limit=1  "runs today", as `total`
 *   GET /api/v1/runs?limit=10                    the recent runs list
 *
 * The alerts feed (#167) is read by the header's notification menu, not by
 * this page (ADR-0054); `fetchAlerts` stays here beside the other reads of the
 * same API, and views/alerts calls it.
 *
 * The second one is worth a word. doc 06 §3.1 asks for "runs today" and the
 * overview response has no such field; doc 06 §8 anti-pattern 10 rules out
 * counting one without a window. `RunFilter.From` is applied in SQL and
 * `RunPage.total` is `count(*) OVER ()` over the filtered set, so asking the
 * server for one row and reading its total is an exact windowed count that
 * costs one round trip and ships no table to the client (§7).
 *
 * They are requested together and reported apart, each when it arrives
 * (FE-173): the counts answer in a fraction of the time the runs index
 * takes, and a page that waited for all three showed nothing for as long as
 * the slowest. A failure of the runs index must not blank the counts that
 * did arrive, and an absent count must not render as zero (P2) — so each
 * result is a value, still out, or absent, and the cards say which.
 *
 * NOTHING HERE IS CACHED. There is no store, no stale-while-revalidate and no
 * retained response between mounts: `reload` re-runs the reads. That is not
 * frugality, it is doc 06 §8 anti-pattern 1 — a retained answer rendered as a
 * current one — kept out by having nowhere for it to live. This view renders
 * no verification verdict at all, so no `liveness` is in play here; if that
 * ever changes, a retained response has to be reported as `{ source: "cache" }`
 * and the compiler will insist.
 */

import { useCallback, useEffect, useState } from "react";

import { startOfUtcDay } from "./format";
import type {
  AlertRecord,
  AlertsPage,
  OverviewData,
  PassRate,
  RunPage,
  RunSummary,
  WindowedCount,
} from "./types";

/** Same-origin by default: the dashboard is served beside its query API. */
export const DEFAULT_API_BASE = "/api/v1";

/** doc 06 §3.1's "last ~10". */
export const RECENT_RUNS_LIMIT = 10;

/**
 * How many alerts the overview reads to build its feed (RM-102, #167).
 *
 * Larger than RECENT_RUNS_LIMIT deliberately: P3 makes this the loudest
 * thing on the page, and `GET /api/v1/alerts` has no "unresolved only"
 * filter (it is filterable by event_type alone, per #167's scope), so a
 * resolved alert can sit between two open ones in the newest-first order.
 * Fetching a wider page keeps a handful of recent resolutions from hiding an
 * older open alert from view. Still bounded — MaxPageSize is 200 server-side
 * — and the notification menu notes how many open ones it does not list.
 */
export const ALERTS_FEED_LIMIT = 50;

async function getJSON(url: string, signal: AbortSignal): Promise<unknown> {
  const response = await fetch(url, {
    signal,
    headers: { Accept: "application/json" },
  });
  if (!response.ok) {
    throw new Error(`${url} answered ${response.status}`);
  }
  return (await response.json()) as unknown;
}

/** `GET /api/v1/overview`. */
export async function fetchOverview(
  base: string,
  signal: AbortSignal,
): Promise<OverviewData> {
  const body = await getJSON(`${base}/overview`, signal);
  if (!isOverview(body)) {
    throw new Error(`${base}/overview did not answer with an overview`);
  }
  return body;
}

/** Runs registered since midnight UTC, counted by the server. */
export async function fetchRunsToday(
  base: string,
  now: Date,
  signal: AbortSignal,
): Promise<WindowedCount> {
  const since = startOfUtcDay(now);
  const url = `${base}/runs?from=${encodeURIComponent(since.toISOString())}&limit=1`;
  const body = await getJSON(url, signal);
  if (!isRunPage(body)) throw new Error(`${url} did not answer with a run page`);
  return { count: body.total, since };
}

/** The most recent runs, newest first — the server's own ordering. */
export async function fetchRecentRuns(
  base: string,
  signal: AbortSignal,
): Promise<readonly RunSummary[]> {
  const url = `${base}/runs?limit=${RECENT_RUNS_LIMIT}`;
  const body = await getJSON(url, signal);
  if (!isRunPage(body)) throw new Error(`${url} did not answer with a run page`);
  return body.runs;
}

/** `GET /api/v1/verification/recent`: the three checks run live on the most
 * recent recorded commits. Undefined when there is no commit to check. */
export async function fetchRecentVerification(
  base: string,
  signal: AbortSignal,
): Promise<PassRate | undefined> {
  const url = `${base}/verification/recent`;
  const body = await getJSON(url, signal);
  if (typeof body !== "object" || body === null) throw new Error(`${url} did not answer with a measurement`);
  const o = body as Record<string, unknown>;
  const n = (k: string) => (typeof o[k] === "number" ? (o[k] as number) : NaN);
  const checked = n("checked");
  if (Number.isNaN(checked) || typeof o["measured_at"] !== "string") {
    throw new Error(`${url} did not answer with a measurement`);
  }
  if (checked === 0) return undefined;
  return {
    checked,
    verified: n("verified"),
    failed: n("failed"),
    unavailable: n("unavailable"),
    measuredAt: new Date(o["measured_at"] as string),
    liveness: { source: "live" },
  };
}

/** The most recent alert events, newest first — RM-102, #167. */
export async function fetchAlerts(
  base: string,
  signal: AbortSignal,
): Promise<readonly AlertRecord[]> {
  const url = `${base}/alerts?limit=${ALERTS_FEED_LIMIT}`;
  const body = await getJSON(url, signal);
  if (!isAlertsPage(body)) throw new Error(`${url} did not answer with an alerts page`);
  return body.alerts;
}

/** What the view has in hand. Three reads, reported separately. */
export interface OverviewResource {
  readonly status: "loading" | "ready" | "failed";
  readonly overview: OverviewData | null;
  /** Undefined when the count did not arrive: the card says "not counted"
   * rather than showing a zero nobody measured. */
  readonly runsToday: WindowedCount | undefined;
  /** That read is still out. */
  readonly runsTodayPending: boolean;
  /** Null when the list did not arrive; empty when it did and there are none. */
  readonly recentRuns: readonly RunSummary[] | null;
  /** That read is still out. */
  readonly recentRunsPending: boolean;
  /** Verbatim, for the reader (doc 06 §6.1). */
  readonly error: string;
  /** The live pass rate, once measured; undefined while measuring, on a
   * failed measurement, or with no commit to check. */
  readonly passRate: PassRate | undefined;
  /** The live measurement is still running. */
  readonly measuring: boolean;
  readonly reload: () => void;
}

/** The counts read, on its own: what the header's heartbeat needs. */
export interface OverviewCounts {
  readonly status: "loading" | "ready" | "failed";
  readonly overview: OverviewData | null;
  /** Verbatim, for the reader (doc 06 §6.1). */
  readonly error: string;
}

const COUNTS_PENDING: OverviewCounts = { status: "loading", overview: null, error: "" };

interface RunsReads {
  readonly runsToday: WindowedCount | undefined;
  readonly runsTodayPending: boolean;
  readonly recentRuns: readonly RunSummary[] | null;
  readonly recentRunsPending: boolean;
}

const RUNS_PENDING: RunsReads = {
  runsToday: undefined,
  runsTodayPending: true,
  recentRuns: null,
  recentRunsPending: true,
};

/** `GET /overview`, once per mount and again when `nonce` changes. */
export function useOverviewCounts({ base = DEFAULT_API_BASE, nonce = 0 }: { base?: string; nonce?: number } = {}): OverviewCounts {
  const [state, setState] = useState<OverviewCounts>(COUNTS_PENDING);
  useEffect(() => {
    const controller = new AbortController();
    let live = true;
    setState(COUNTS_PENDING);
    fetchOverview(base, controller.signal).then(
      (overview) => live && setState({ status: "ready", overview, error: "" }),
      (reason: unknown) => live && setState({ status: "failed", overview: null, error: messageOf(reason) }),
    );
    return () => {
      live = false;
      controller.abort();
    };
  }, [base, nonce]);
  return state;
}

export interface UseOverviewOptions {
  readonly base?: string;
  /** Injected for determinism; defaults to the wall clock at fetch time. */
  readonly now?: Date;
}

/** The overview's reads, run once per mount and again on `reload`. */
export function useOverview({
  base = DEFAULT_API_BASE,
  now,
}: UseOverviewOptions = {}): OverviewResource {
  const [nonce, setNonce] = useState(0);
  const reload = useCallback(() => setNonce((n) => n + 1), []);
  const clock = now?.getTime();
  const counts = useOverviewCounts({ base, nonce });

  // The two runs reads, each reported when it lands (FE-173).
  const [runs, setRuns] = useState<RunsReads>(RUNS_PENDING);
  useEffect(() => {
    const controller = new AbortController();
    const at = clock === undefined ? new Date() : new Date(clock);
    let live = true;
    setRuns(RUNS_PENDING);
    fetchRunsToday(base, at, controller.signal).then(
      (runsToday) => live && setRuns((r) => ({ ...r, runsToday, runsTodayPending: false })),
      () => live && setRuns((r) => ({ ...r, runsToday: undefined, runsTodayPending: false })),
    );
    fetchRecentRuns(base, controller.signal).then(
      (recentRuns) => live && setRuns((r) => ({ ...r, recentRuns, recentRunsPending: false })),
      () => live && setRuns((r) => ({ ...r, recentRuns: null, recentRunsPending: false })),
    );
    return () => {
      live = false;
      controller.abort();
    };
  }, [base, clock, nonce]);

  // The pass rate runs twenty live proofs, so it is its own read: the page
  // never waits for it, and the card says it is checking until it lands.
  const [rate, setRate] = useState<{ passRate: PassRate | undefined; measuring: boolean }>({
    passRate: undefined,
    measuring: true,
  });
  useEffect(() => {
    const controller = new AbortController();
    let live = true;
    setRate({ passRate: undefined, measuring: true });
    fetchRecentVerification(base, controller.signal).then(
      (passRate) => live && setRate({ passRate, measuring: false }),
      () => live && setRate({ passRate: undefined, measuring: false }),
    );
    return () => {
      live = false;
      controller.abort();
    };
  }, [base, nonce]);

  return { ...counts, ...runs, ...rate, reload };
}

function messageOf(reason: unknown): string {
  return reason instanceof Error ? reason.message : String(reason);
}

/* The two shape checks. They are narrow on purpose: enough to know the body is
 * the response it claims to be, and no schema layer to drift from the Go
 * types. A body that fails one is an error the reader is told about, never a
 * partial render of whatever did parse. */

function isOverview(body: unknown): body is OverviewData {
  if (typeof body !== "object" || body === null) return false;
  const o = body as Record<string, unknown>;
  return (
    typeof o["active_runs"] === "number" &&
    // #256's two counts are required, not optional: a build that rendered
    // `undefined` as a count would print "NaN" where a number belongs, and a
    // server that does not send them is a server this dashboard cannot report
    // the lifecycle of. Saying so beats guessing (P2).
    typeof o["lapsed_runs"] === "number" &&
    typeof o["abandoned_runs"] === "number" &&
    typeof o["commits_recorded"] === "number" &&
    typeof o["open_alerts"] === "number" &&
    typeof o["anchor"] === "object" &&
    o["anchor"] !== null
  );
}

function isRunPage(body: unknown): body is RunPage {
  if (typeof body !== "object" || body === null) return false;
  const o = body as Record<string, unknown>;
  return typeof o["total"] === "number" && Array.isArray(o["runs"]);
}

function isAlertsPage(body: unknown): body is AlertsPage {
  if (typeof body !== "object" || body === null) return false;
  const o = body as Record<string, unknown>;
  return typeof o["total"] === "number" && Array.isArray(o["alerts"]);
}
