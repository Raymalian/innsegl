// SPDX-License-Identifier: Apache-2.0

/*
 * #616 (ADR-0082): the account page's "Unlock keys" section, and the
 * unlock page. The banner shown when the core reports that the CA cannot
 * sign is on every page now (CannotSignBanner.tsx, mounted by App.tsx).
 *
 * Mounted once, from AccountPage. Only an owner or admin of the operator
 * organisation sees any of it, the same bar the API holds; for anyone else
 * it renders nothing and reads nothing. A 403 or 404 from the API (another
 * role, or an API without these routes) also renders nothing.
 *
 * The unlock page is this component's own region on /account/unlock, opened by
 * `/account/unlock?unlock` in the address, which is where the banner links.
 */

import { useCallback, useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from "react";

import { CopyButton, wordFor } from "../auth/accountShared";
import { AuthRequestError, type WebAuthnBrowser } from "../auth/client";
import { formatDate } from "../auth/format";
import {
  card,
  degraded,
  fieldInput,
  fieldLabel,
  fieldStack,
  focusRing,
  idValue,
  itemActions,
  itemFacts,
  itemList,
  itemMain,
  itemRow,
  itemTitle,
  link,
  machineStatusPill,
  mutedText,
  neutralPill,
  noticeBase,
  noticeBody,
  primaryButton,
  proseText,
  secondaryButton,
  secondaryText,
  section,
  sectionHeader,
  sectionHeading,
  smallButton,
  srOnly,
  subHeading,
} from "../auth/styles";
import { identifierText } from "../../components/common/styles";
import type { AccountOrganisation } from "../auth/types";
import {
  EnrolStepError,
  NoPRFError,
  NoWebAuthnError,
  NotSealedToThisKeyError,
  browserSupport,
  enrolUnlockKey,
  fetchUnlockKeys,
  revokeUnlockKey,
  unlockCA,
  type BrowserSupport,
  type CustodyStatus,
  type UnlockKey,
  type UnlockKeyList,
} from "./api";
import { strings } from "./strings";
import { custodyChangedEvent } from "./CannotSignBanner";
import { Link, navigate, usePath } from "../../app/router";
import { accountPath } from "../../app/routes";

export interface UnlockKeysProps {
  readonly organisations: readonly AccountOrganisation[];
  readonly browser: WebAuthnBrowser;
  /** Injected for tests; defaults to the real one. */
  readonly userAgent?: string;
}

const s = strings.section;

export function UnlockKeys({ organisations, browser, userAgent }: UnlockKeysProps) {
  const operator = organisations.filter((o) => o.operator && (o.role === "owner" || o.role === "admin"));
  if (operator.length === 0) return <NotYours />;
  return (
    <UnlockKeysLoaded
      browser={browser}
      isOwner={operator.some((o) => o.role === "owner")}
      support={browserSupport(browser.supported, userAgent ?? navigator.userAgent)}
    />
  );
}

/** What the area says to a person who cannot manage unlock keys, so the
 * page is never a title over nothing. */
function NotYours() {
  return <p className={`${card} text-prose leading-prose text-ink-secondary`}>{s.notYours}</p>;
}

type ListLoad =
  | { readonly status: "loading" }
  | { readonly status: "loaded"; readonly data: UnlockKeyList }
  | { readonly status: "hidden" }
  | { readonly status: "failed"; readonly message: string };

function hiddenFor(err: unknown): boolean {
  return err instanceof AuthRequestError && (err.status === 403 || err.status === 404);
}

function initialUnlockOpen(): boolean {
  return new URLSearchParams(window.location.search).has("unlock");
}

/** The words for a ceremony that did not finish. */
function messageFor(err: unknown, fallback: string): string {
  if (err instanceof NoPRFError) return strings.support.noPRF;
  if (err instanceof NoWebAuthnError) return strings.support.none;
  if (err instanceof NotSealedToThisKeyError) return strings.unlock.notSealed;
  if (err instanceof AuthRequestError) return err.message;
  if (err instanceof EnrolStepError) {
    if (err.browserName === "NotAllowedError" || err.browserName === "AbortError") {
      return strings.support.stepClosed(err.step);
    }
    if (err.step === "create" && err.browserName === "InvalidStateError") return strings.support.alreadyAdded;
    return strings.support.stepFailed(err.step, err.browserError);
  }
  if (err instanceof Error && (err.name === "NotAllowedError" || err.name === "AbortError")) {
    return strings.support.cancelled;
  }
  return fallback;
}

function UnlockKeysLoaded({
  browser,
  isOwner,
  support,
}: {
  readonly browser: WebAuthnBrowser;
  readonly isOwner: boolean;
  readonly support: BrowserSupport;
}) {
  const [list, setList] = useState<ListLoad>({ status: "loading" });
  const [unlockOpen, setUnlockOpen] = useState(initialUnlockOpen);
  // The banner on every page links here (CannotSignBanner.tsx): opening
  // /account/unlock?unlock while this page is already showing opens the unlock page.
  const path = usePath();
  useEffect(() => {
    if (new URL(path, "http://dashboard.invalid").searchParams.has("unlock")) setUnlockOpen(true);
  }, [path]);

  const reloadList = useCallback(() => {
    void (async () => {
      try {
        setList({ status: "loaded", data: await fetchUnlockKeys() });
      } catch (err) {
        setList(
          hiddenFor(err)
            ? { status: "hidden" }
            : { status: "failed", message: err instanceof AuthRequestError ? err.message : s.loadFailed },
        );
      }
    })();
  }, []);

  useEffect(() => {
    reloadList();
  }, [reloadList]);

  if (list.status === "hidden") return <NotYours />;

  return (
    <>
      {unlockOpen && (
        <UnlockPage
          browser={browser}
          support={support}
          onUnlocked={() => {
            reloadList();
            window.dispatchEvent(new Event(custodyChangedEvent));
          }}
          onClose={() => {
            setUnlockOpen(false);
            navigate(accountPath("unlock"), { replace: true });
          }}
        />
      )}
      <UnlockKeysSection
        list={list}
        browser={browser}
        isOwner={isOwner}
        support={support}
        reload={reloadList}
      />
    </>
  );
}

// ---------------------------------------------------------------------------
// The unlock page
// ---------------------------------------------------------------------------

type UnlockPhase =
  | { readonly status: "idle" }
  | { readonly status: "working" }
  | { readonly status: "done"; readonly canSign: boolean }
  | { readonly status: "failed"; readonly message: string };

function SupportNote({ support }: { readonly support: BrowserSupport }) {
  if (support === "ok") return null;
  return (
    <p className={`${noticeBase} ${degraded}`}>
      <span className={noticeBody}>{support === "webkit" ? strings.support.webkit : strings.support.none}</span>
    </p>
  );
}

function UnlockPage({
  browser,
  support,
  onUnlocked,
  onClose,
}: {
  readonly browser: WebAuthnBrowser;
  readonly support: BrowserSupport;
  readonly onUnlocked: (status: CustodyStatus) => void;
  readonly onClose: () => void;
}) {
  const headingId = useId();
  const headingRef = useRef<HTMLHeadingElement>(null);
  const [phase, setPhase] = useState<UnlockPhase>({ status: "idle" });
  const u = strings.unlock;

  useEffect(() => {
    headingRef.current?.focus();
  }, []);

  const run = async () => {
    setPhase({ status: "working" });
    try {
      const status = await unlockCA(browser);
      setPhase({ status: "done", canSign: status.can_sign });
      onUnlocked(status);
    } catch (err) {
      setPhase({ status: "failed", message: messageFor(err, u.failed) });
    }
  };

  return (
    <section id="unlock" aria-labelledby={headingId} className={`${card} ${section}`}>
      <div className={sectionHeader}>
        <h2 id={headingId} ref={headingRef} tabIndex={-1} className={`${sectionHeading} ${focusRing}`}>
          {u.heading}
        </h2>
        <button type="button" onClick={onClose} className={smallButton}>
          {u.close}
        </button>
      </div>
      <p className={`max-w-prose ${proseText}`}>{u.intro}</p>
      <SupportNote support={support} />
      {phase.status !== "done" && (
        <button
          type="button"
          disabled={support !== "ok" || phase.status === "working"}
          onClick={() => void run()}
          className={`${primaryButton} ${focusRing}`}
        >
          {phase.status === "working" ? u.working : u.button}
        </button>
      )}
      {phase.status === "done" && (
        <p role="status" className={`${noticeBase} ${phase.canSign ? secondaryText : degraded}`}>
          <span className={noticeBody}>{phase.canSign ? u.done : u.doneButStill}</span>
        </p>
      )}
      {phase.status === "failed" && (
        <p role="alert" className={`${noticeBase} ${degraded}`}>
          <span className={noticeBody}>{phase.message}</span>
        </p>
      )}
    </section>
  );
}

// ---------------------------------------------------------------------------
// The section
// ---------------------------------------------------------------------------

function UnlockKeysSection({
  list,
  browser,
  isOwner,
  support,
  reload,
}: {
  readonly list: ListLoad;
  readonly browser: WebAuthnBrowser;
  readonly isOwner: boolean;
  readonly support: BrowserSupport;
  readonly reload: () => void;
}) {
  const headingId = useId();
  const keys = list.status === "loaded" ? list.data.keys : [];

  return (
    <section aria-labelledby={headingId} className={section}>
      <div className={sectionHeader}>
        <h2 id={headingId} className={sectionHeading}>
          {s.heading}
        </h2>
      </div>
      <WhatItIsFor />

      {list.status === "loading" && <p className={`text-body ${mutedText}`}>{s.loading}</p>}
      {list.status === "failed" && (
        <p role="alert" className={`${noticeBase} ${degraded}`}>
          <span className={noticeBody}>{list.message}</span>
        </p>
      )}

      {list.status === "loaded" && (
        <>
          {!list.data.custody.enabled ? (
            <p className={`text-body ${secondaryText}`}>{s.custodyOff}</p>
          ) : (
            !list.data.custody.reachable && <p className={`text-body ${secondaryText}`}>{s.custodyUnreachable}</p>
          )}
          {keys.length === 0 ? (
            <p className={`text-body ${secondaryText}`}>{s.empty}</p>
          ) : (
            <KeysList labelledBy={headingId} keys={keys} browser={browser} isOwner={isOwner} reload={reload} />
          )}
          {list.data.custody.enabled && !keys.some((k) => k.state === "active") && <KeySteps keys={keys} />}
          <AddUnlockKey count={keys.length} browser={browser} support={support} reload={reload} />
        </>
      )}
    </section>
  );
}

/**
 * What stands between a new key and one that unlocks, as the three steps
 * they are. With a pending key it is that key's own card, with the command
 * that applies it; with none it says what adding one will ask for.
 */
function KeySteps({ keys }: { readonly keys: readonly UnlockKey[] }) {
  const pending = keys.filter((k) => k.state === "pending");
  const cards: readonly (UnlockKey | null)[] = pending.length === 0 ? [null] : pending;
  return (
    <>
      {cards.map((k) => {
        const command = s.activationCommand(k === null ? s.activationPlaceholder : k.custody_recipient);
        return (
          <div key={k === null ? "none" : k.id} className={card}>
            <div className="flex flex-col gap-1">
              <h3 className={subHeading}>{k === null ? s.stepsHeading : s.stepsHeadingFor(k.label)}</h3>
              <p className={`max-w-prose text-body leading-prose ${secondaryText}`}>{s.activationNote}</p>
            </div>
            <ol className="flex flex-col gap-4">
              <Step n={1} state={k === null ? "next" : "done"} title={s.stepAdd}>
                <p className={`text-body leading-prose ${secondaryText}`}>{s.stepAddBody}</p>
              </Step>
              <Step n={2} state={k === null ? "later" : "next"} title={s.stepApply}>
                <div className={`${commandFrame} flex flex-wrap items-stretch`}>
                  <code className={`${identifierText} min-w-0 flex-1 break-all px-3 py-2 text-body text-ink`}>
                    {command}
                  </code>
                  {k !== null && <CopyButton value={command} label={s.copyCommand} className={commandCopy} />}
                </div>
                <p className={`max-w-prose text-body leading-prose ${secondaryText}`}>{s.stepApplyBody}</p>
              </Step>
              <Step n={3} state="later" title={s.stepProve}>
                <p className={`text-body leading-prose ${secondaryText}`}>{s.stepProveBody}</p>
              </Step>
            </ol>
          </div>
        );
      })}
    </>
  );
}

function Step({
  n,
  state,
  title,
  children,
}: {
  readonly n: number;
  readonly state: "done" | "next" | "later";
  readonly title: string;
  readonly children: ReactNode;
}) {
  const marker =
    state === "next"
      ? "border-accent-line bg-accent-emphasis text-ink-on-emphasis"
      : state === "done"
        ? "border-line bg-sunken text-ink-secondary"
        : "border-line bg-surface text-ink-secondary";
  return (
    <li className="flex gap-3">
      <span
        aria-hidden="true"
        className={`mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full border-[length:var(--innsegl-border-width-hairline)] border-solid text-body font-medium tabular-nums ${marker}`}
      >
        {state === "done" ? "\u2713" : n}
      </span>
      <div className="flex min-w-0 flex-1 flex-col gap-2">
        <p className={state === "later" ? `font-medium ${secondaryText}` : "font-medium text-ink"}>
          {state === "done" && <span className={srOnly}>{s.stepDone}</span>}
          {state === "next" && <span className={srOnly}>{s.stepNext}</span>}
          {title}
        </p>
        {state !== "done" && children}
      </div>
    </li>
  );
}

type RowPhase =
  | { readonly status: "idle" }
  | { readonly status: "confirming" }
  | { readonly status: "working" }
  | { readonly status: "failed"; readonly message: string };

/** A command and its copy control as one framed row. */
const commandFrame =
  "overflow-hidden rounded-sm border-[length:var(--innsegl-border-width-hairline)] border-solid border-line-strong bg-sunken";
const commandCopy = `border-l-[length:var(--innsegl-border-width-hairline)] border-solid border-line-strong bg-surface px-4 py-2 text-body font-medium text-ink whitespace-nowrap hover:bg-hover ${focusRing}`;

/** A plain, bordered notice for something that went well. */
const hairlineNotice =
  "border-[length:var(--innsegl-border-width-hairline)] border-solid border-line bg-sunken text-ink-secondary";

function statePill(state: string): string {
  return machineStatusPill[state] ?? neutralPill;
}

/**
 * FE-165: what an unlock key is for, before any is listed: when it is
 * needed, why, and what using one takes. And the one thing it is not.
 */
function WhatItIsFor() {
  const headingId = useId();
  return (
    <section aria-labelledby={headingId} className={card}>
      <h3 id={headingId} className={subHeading}>
        {s.whatHeading}
      </h3>
      <ol className="grid gap-4 sm:grid-cols-3">
        {s.whatPoints.map((point) => (
          <li key={point.title} className="flex flex-col gap-1">
            <h4 className="font-semibold text-ink">{point.title}</h4>
            <p className={itemFacts}>{point.body}</p>
          </li>
        ))}
      </ol>
      <p className={`${itemFacts} flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-line pt-4`}>
        <span>{s.notSignIn}</span>
        <Link to={accountPath("sign-in")} className={link}>
          {s.signInLink}
        </Link>
      </p>
    </section>
  );
}

function KeysList({
  labelledBy,
  keys,
  browser,
  isOwner,
  reload,
}: {
  readonly labelledBy: string;
  readonly keys: readonly UnlockKey[];
  readonly browser: WebAuthnBrowser;
  readonly isOwner: boolean;
  readonly reload: () => void;
}) {
  const [rows, setRows] = useState<Record<string, RowPhase>>({});
  const rowOf = (id: string): RowPhase => rows[id] ?? { status: "idle" };
  const setRow = (id: string, phase: RowPhase) => setRows((prev) => ({ ...prev, [id]: phase }));

  const revoke = async (id: string) => {
    setRow(id, { status: "working" });
    try {
      await revokeUnlockKey(id, browser);
      setRow(id, { status: "idle" });
      reload();
    } catch (err) {
      setRow(id, { status: "failed", message: messageFor(err, s.revokeFailed) });
    }
  };

  return (
    <ul aria-labelledby={labelledBy} className={itemList}>
      {keys.map((k) => {
        const phase = rowOf(k.id);
        const revocable = k.state !== "revoked" && (k.mine || isOwner);
        return (
          <li key={k.id} className={itemRow}>
            <div className={itemMain}>
              <div className={itemTitle}>
                <span>{k.label}</span>
                <span className={statePill(k.state)}>{wordFor(s.states, k.state)}</span>
              </div>
              <span className={itemFacts}>
                {s.keyFacts(formatDate(k.created_at), k.last_used_at === null ? null : formatDate(k.last_used_at))}
              </span>
              {!k.mine && <span className={itemFacts}>{s.ownerOf(k.owner)}</span>}
              <span className={`${itemFacts} flex flex-wrap items-baseline gap-2`}>
                <span>{s.fingerprintLabel}</span>
                <code className={`${idValue} break-all`}>{k.custody_fingerprint}</code>
              </span>
              {phase.status === "failed" && (
                <p role="alert" className={mutedText}>
                  {phase.message}
                </p>
              )}
            </div>
            {revocable && phase.status === "confirming" && (
              <div className={`${itemActions} basis-full`}>
                <span className={`max-w-prose ${secondaryText}`}>{s.revokeConfirmPrompt}</span>
                <button type="button" onClick={() => void revoke(k.id)} className={secondaryButton}>
                  {s.revokeConfirmButton}
                </button>
                <button type="button" onClick={() => setRow(k.id, { status: "idle" })} className={secondaryButton}>
                  {s.revokeCancelButton}
                </button>
              </div>
            )}
            {revocable && phase.status !== "confirming" && (
              <div className={itemActions}>
                <button
                  type="button"
                  disabled={phase.status === "working"}
                  onClick={() => setRow(k.id, { status: "confirming" })}
                  className={secondaryButton}
                >
                  {phase.status === "working" ? s.revokeWorking : s.revokeButton}
                </button>
              </div>
            )}
          </li>
        );
      })}
    </ul>
  );
}

type AddPhase =
  | { readonly status: "idle" }
  | { readonly status: "working" }
  | { readonly status: "added" }
  | { readonly status: "failed"; readonly message: string };

function AddUnlockKey({
  count,
  browser,
  support,
  reload,
}: {
  readonly count: number;
  readonly browser: WebAuthnBrowser;
  readonly support: BrowserSupport;
  readonly reload: () => void;
}) {
  const labelId = useId();
  const hintId = useId();
  const [label, setLabel] = useState(() => s.defaultLabel(count + 1));
  const [phase, setPhase] = useState<AddPhase>({ status: "idle" });

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setPhase({ status: "working" });
    try {
      await enrolUnlockKey(label.trim(), browser);
      setPhase({ status: "added" });
      setLabel(s.defaultLabel(count + 2));
      reload();
    } catch (err) {
      setPhase({ status: "failed", message: messageFor(err, s.addFailed) });
    }
  };

  return (
    <div className={card}>
      <div className="flex flex-col gap-2">
        <h3 className={subHeading}>{s.addHeading}</h3>
        <p className={`max-w-prose text-body leading-prose ${secondaryText}`}>{s.addIntro}</p>
        <ol className={`flex max-w-prose list-decimal flex-col gap-1 pl-5 text-body leading-prose ${secondaryText}`}>
          {s.addPrompts.map((prompt) => (
            <li key={prompt}>{prompt}</li>
          ))}
        </ol>
      </div>
      <SupportNote support={support} />
      <form onSubmit={(e) => void submit(e)} className="flex flex-wrap items-end gap-3">
        <div className={`${fieldStack} min-w-[12rem] flex-1 sm:max-w-[22rem]`}>
          <label htmlFor={labelId} className={`text-body ${fieldLabel}`}>
            {s.addLabel}
          </label>
          <input
            id={labelId}
            type="text"
            required
            maxLength={64}
            autoComplete="off"
            aria-describedby={hintId}
            value={label}
            onChange={(event) => setLabel(event.target.value)}
            className={`${fieldInput} ${focusRing}`}
          />
        </div>
        <button
          type="submit"
          disabled={support !== "ok" || phase.status === "working"}
          className={`${primaryButton.replace("self-start", "self-end")} ${focusRing}`}
        >
          {phase.status === "working" ? s.addWorking : s.addButton}
        </button>
      </form>
      <span id={hintId} className={`text-body ${secondaryText}`}>
        {s.addLabelHint}
      </span>
      {phase.status === "added" && (
        <p role="status" className={`${noticeBase} ${hairlineNotice}`}>
          <span className={noticeBody}>{s.addedNotice}</span>
        </p>
      )}
      {phase.status === "failed" && (
        <p role="alert" className={`${noticeBase} ${degraded}`}>
          <span className={noticeBody}>{phase.message}</span>
        </p>
      )}
    </div>
  );
}
