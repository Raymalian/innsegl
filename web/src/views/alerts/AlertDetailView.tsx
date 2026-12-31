// SPDX-License-Identifier: Apache-2.0

/*
 * The alert detail view, wired — ADR-0054, doc 06 §4.6, P2.
 *
 * Four states, not two, for the reason every other view gives: loading with a
 * bound, a failed read (amber, with the reason), an alert the feed does not
 * hold (neutral — it is a fact about the address, not a fault), and the alert.
 */

import type { ViewProps } from "../../app/App";
import { EmptyState } from "../../components/common/EmptyState";
import { ErrorState } from "../../components/common/ErrorState";
import { LoadingState } from "../../components/common/LoadingState";
import { StalenessIndicator } from "../../components/common/StalenessIndicator";
import { DEFAULT_API_BASE } from "../overview/data";
import { useEffect, useState } from "react";

import type { RunSummary } from "../overview/types";
import { AlertDetail, type AlertRun } from "./AlertDetail";
import { useAlert } from "./data";
import { strings } from "./strings";

/** How the run an alert names is read: FE-178. Injected so a test never
 * touches the network. */
export type FetchAlertRun = (runId: string, signal: AbortSignal) => Promise<RunSummary>;

const fetchAlertRun: FetchAlertRun = async (runId, signal) => {
  const response = await fetch(`/api/v1/runs/${encodeURIComponent(runId)}`, {
    signal,
    credentials: "same-origin",
  });
  if (!response.ok) throw new Error(`${response.status}`);
  return (await response.json()) as RunSummary;
};

/** The run the alert names. Its own read, beside the alert's: the alert is
 * shown at once, and a run that cannot be read is said so, not hidden. */
function useAlertRun(runId: string, read: FetchAlertRun): AlertRun | undefined {
  const [result, setResult] = useState<{ readonly of: string; readonly run: AlertRun }>();
  useEffect(() => {
    if (runId === "") return;
    const controller = new AbortController();
    read(runId, controller.signal).then(
      (run) => {
        if (controller.signal.aborted) return;
        const whole =
          typeof run?.agent_type === "string" &&
          typeof run.task_ref === "string" &&
          Array.isArray(run.repos);
        setResult({ of: runId, run: whole ? { state: "read", run } : { state: "failed" } });
      },
      () => {
        if (!controller.signal.aborted) setResult({ of: runId, run: { state: "failed" } });
      },
    );
    return () => controller.abort();
  }, [runId, read]);
  if (runId === "") return undefined;
  return result?.of === runId ? result.run : { state: "pending" };
}

export interface AlertDetailViewProps extends ViewProps {
  readonly fetchRun?: FetchAlertRun;
  readonly apiBase?: string;
  readonly now?: Date;
}

export function AlertDetailView({
  route,
  apiBase = DEFAULT_API_BASE,
  now,
  fetchRun = fetchAlertRun,
}: AlertDetailViewProps) {
  const eventId = route.view === "alert" ? route.eventId : "";
  const resource = useAlert(apiBase, eventId);
  const run = useAlertRun(resource.alert?.run_id ?? "", fetchRun);

  switch (resource.status) {
    case "loading":
      return <LoadingState what={strings.detail.loadingWhat} onRetry={resource.reload} />;
    case "failed":
      return (
        <ErrorState
          detail={strings.detail.failedWith(resource.error)}
          onRetry={resource.reload}
        />
      );
    case "absent":
      return (
        <EmptyState
          title={strings.detail.notFoundTitle}
          detail={strings.detail.notFoundDetail}
        />
      );
    case "found":
      return (
        <>
          <StalenessIndicator />
          <AlertDetail
            alert={resource.alert!}
            apiBase={apiBase}
            onResolved={resource.reload}
            {...(run === undefined ? {} : { run })}
            {...(now === undefined ? {} : { now })}
          />
        </>
      );
  }
}
