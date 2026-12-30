// SPDX-License-Identifier: Apache-2.0

/*
 * The overview, wired to the query API — doc 06 §3.1, §4.6, §7.
 *
 * Two components, and the second is the one the shell needs.
 *
 * `OverviewView` is what `App`'s view registry renders at "/". It reads,
 * renders the loading state that times out into an explicit error (doc 06
 * §4.6, FE-011), and hands the data to the presentational `Overview`.
 *
 * `OverviewHeartbeat` is doc 06 §3.1's "persistent header (all views)". The
 * header is the shell's — `App` takes the content as a `heartbeat` prop
 * precisely so a view can fill the slot without reaching into the chrome —
 * and this is what fills it. It reads the same endpoint and renders nothing
 * but the pulse, in every state including the two the read itself can be in.
 *
 * The wiring the supervisor has to do, in `web/src/app/main.tsx`, is two
 * lines and no edit to `App`:
 *
 *   import { OverviewHeartbeat, OverviewView } from "../views/overview";
 *   <App views={{ overview: OverviewView }} heartbeat={<OverviewHeartbeat />} />
 *
 * doc 06 P6: everything here is a GET. There is no request in this file that
 * could write, and `internal/api` refuses every method but GET, HEAD and
 * OPTIONS on every path anyway — a client is a suggestion, and the database
 * role is what actually stops a write.
 */

import { ErrorState, LoadingState } from "../../components/common";
import { AnchoringPulse, DEFAULT_LAG_BOUND_MS } from "./AnchoringPulse";
import { DEFAULT_API_BASE, useOverview, useOverviewCounts } from "./data";
import { Overview } from "./Overview";
import { strings } from "./strings";
import { useTrustState } from "./TrustExpiryNotice";

export interface OverviewViewProps {
  /** Where the query API lives. Same-origin by default. */
  readonly apiBase?: string;
  /** The configured anchoring-lag bound. Not served by the query API — see
   * AnchoringPulse's DEFAULT_LAG_BOUND_MS. */
  readonly lagBoundMs?: number;
  /** Injected for determinism; defaults to the wall clock. */
  readonly now?: Date;
}

export function OverviewView({
  apiBase = DEFAULT_API_BASE,
  now,
}: OverviewViewProps = {}) {
  const resource = useOverview({ base: apiBase, now });
  const trust = useTrustState(apiBase);

  if (resource.status === "loading") {
    return <LoadingState what={strings.loading.what} onRetry={resource.reload} />;
  }

  /* The ledger did not answer. doc 06 §4.6: "showing nothing rather than
   * guessing".
   *
   * The heartbeat is NOT re-rendered here, and §3.1's "never hidden" is still
   * kept — by the header, which is where §3.1 puts it and which has its own
   * read and its own words for a failed one (`OverviewHeartbeat` below). A
   * second pulse in the body was the duplicate FE-114 removed, and this path
   * is where it did the most damage: the body said "couldn't read" beside a
   * header that had already said it. */
  if (resource.overview === null) {
    return (
      <ErrorState
        detail={strings.error.withReason(resource.error)}
        onRetry={resource.reload}
      />
    );
  }

  return (
    <Overview
      data={resource.overview}
      runsToday={resource.runsToday}
      runsTodayPending={resource.runsTodayPending}
      recentRuns={resource.recentRuns}
      recentRunsPending={resource.recentRunsPending}
      passRate={resource.passRate}
      measuring={resource.measuring}
      trustExpiries={trust.expiries}
      trustProblems={trust.problems}
      apiBase={apiBase}
      now={now}
    />
  );
}

/** doc 06 §3.1's heartbeat, for the shell's header slot. */
export function OverviewHeartbeat({
  apiBase = DEFAULT_API_BASE,
  lagBoundMs = DEFAULT_LAG_BOUND_MS,
  now,
}: OverviewViewProps = {}) {
  // The counts and nothing else: the pulse reads one field of them, and the
  // page's other reads are the slow ones (FE-173).
  const resource = useOverviewCounts({ base: apiBase });
  return (
    <AnchoringPulse
      anchor={resource.status === "loading" ? undefined : (resource.overview?.anchor ?? null)}
      lagBoundMs={lagBoundMs}
      now={now}
    />
  );
}
