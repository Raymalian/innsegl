// SPDX-License-Identifier: Apache-2.0

/*
 * A run, beside the list it was picked from: FE-177.
 *
 * Everything here is what the run's row already holds, set out with room:
 * its identity to copy, its moments in order (FE-181) and the way to its
 * full page. It reads
 * nothing from the server and asserts no verification verdict: the list ran
 * no live check, and neither does this (doc 06 §8 anti-pattern 1).
 */

import { useEffect, useRef, type KeyboardEvent } from "react";

import { Link } from "../../app/router";
import {
  IdentifierChip,
  StatusBadge,
  formatAbsoluteUtc,
  toDateTimeAttribute,
} from "../../components/common";
import { activeFor, isIdle } from "./activity";
import type { RunSummary } from "./api";
import { lastSeenAgo } from "./lastseen";
import { strings } from "./strings";
import {
  beside,
  besideAction,
  besideClose,
  besideFact,
  besideFactLabel,
  besideFacts,
  besideHeading,
  besideIdentity,
  mutedCell,
  timeline,
  timelineItem,
  timelineWhen,
} from "./styles";

export interface RunBesideProps {
  readonly run: RunSummary;
  readonly onClose: () => void;
  readonly now?: Date;
}

export function RunBeside({ run, onClose, now }: RunBesideProps) {
  const at = now ?? new Date();
  const title = useRef<HTMLHeadingElement>(null);

  // A newly opened run announces itself: focus goes to its heading.
  useEffect(() => {
    title.current?.focus();
  }, [run.run_id]);

  const onKey = (event: KeyboardEvent<HTMLElement>) => {
    if (event.key !== "Escape") return;
    event.preventDefault();
    onClose();
  };

  const labels = strings.labels.beside;
  return (
    <aside
      aria-label={strings.formats.besideName(run.task_ref)}
      className={beside}
      onKeyDown={onKey}
    >
      <div className="flex items-start gap-3">
        <div className="flex min-w-0 flex-1 flex-col items-start gap-2">
          <h2 ref={title} tabIndex={-1} className={besideHeading}>
            {strings.formats.besideHeading(run.agent_type, run.task_ref)}
          </h2>
          <StatusBadge
            status={run.status}
            idle={isIdle(run.status, run.last_event_at, at)}
          />
        </div>
        <button
          type="button"
          aria-label={labels.close}
          onClick={onClose}
          className={besideClose}
        >
          <svg
            aria-hidden="true"
            viewBox="0 0 16 16"
            className="h-4 w-4"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.5"
          >
            <path d="M4 4l8 8M12 4l-8 8" />
          </svg>
        </button>
      </div>

      <div className={besideIdentity}>
        <span className={besideFactLabel}>{labels.identity}</span>
        <IdentifierChip value={run.spiffe_id} maxLength={run.spiffe_id.length} />
      </div>

      <dl className={besideFacts}>
        <Fact label={labels.commits}>{strings.formats.commits(run.commits)}</Fact>
        <Fact label={labels.position}>{String(run.chain_position)}</Fact>
        <Fact label={labels.activeFor}>
          {activeFor(run.registered_at, run.last_event_at) ?? strings.labels.table.noTime}
        </Fact>
        <Fact label={labels.repos}>
          {run.repos.length === 0 ? (
            <span className={mutedCell}>{strings.labels.table.noRepos}</span>
          ) : (
            run.repos.join(", ")
          )}
        </Fact>
      </dl>

      <Timeline run={run} now={at} />

      <Link to={{ view: "run", runId: run.run_id }} className={besideAction}>
        {labels.fullRun}
      </Link>
    </aside>
  );
}

function Fact({
  label,
  children,
}: {
  readonly label: string;
  readonly children: React.ReactNode;
}) {
  return (
    <div className={besideFact}>
      <dt className={besideFactLabel}>{label}</dt>
      <dd className="break-words tabular-nums">{children}</dd>
    </div>
  );
}

/**
 * The run's moments, in the order they happen: FE-181.
 *
 * All four are members of the run's row (#256's evidence for its status), so
 * nothing is read. A moment the row does not hold, or holds unreadably, is
 * left out.
 */
function Timeline({ run, now }: { readonly run: RunSummary; readonly now: Date }) {
  const labels = strings.labels.beside;
  /* The newest record the reaper did not write, where the row says which. */
  const lastRecorded = run.last_activity_at ?? run.last_event_at;
  const moments = [
    { label: labels.started, at: run.registered_at },
    {
      label: labels.lastRecorded,
      at: lastRecorded,
      ago: lastSeenAgo(lastRecorded, now).toLowerCase(),
    },
    { label: labels.withdrawn, at: run.withdrawn_at ?? "" },
    { label: labels.restorableUntil, at: run.restorable_until ?? "" },
  ]
    .map((moment) => ({ ...moment, when: new Date(moment.at) }))
    .filter((moment) => moment.at !== "" && !Number.isNaN(moment.when.getTime()));

  return (
    <ol aria-label={labels.timeline} className={timeline}>
      {moments.map((moment) => (
        <li key={moment.label} className={timelineItem}>
          <span data-moment="">{moment.label}</span>
          <time dateTime={toDateTimeAttribute(moment.when)} className={timelineWhen}>
            {formatAbsoluteUtc(moment.when)}
            {moment.ago === undefined ? null : ` (${moment.ago})`}
          </time>
        </li>
      ))}
    </ol>
  );
}
