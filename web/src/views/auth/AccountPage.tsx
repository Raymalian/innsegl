// SPDX-License-Identifier: Apache-2.0

/*
 * ADR-0062's accounts amendment (#445) — the page the top bar's own name
 * link opens: the signed-in person's profile, the passkeys they manage, and
 * their recovery codes. Reached at /account; App.tsx renders it in the main
 * region in place of a routed view, the same exception AuthGate already
 * makes for the sign-in/setup pages — account management is shell/auth
 * infrastructure, not one of doc 06 §3's six ledger views, so it is not in
 * routes.ts's `VIEWS`.
 *
 * Self-contained, like every other view: it fetches its own account read
 * rather than taking one as a prop, and reloads it after every mutation
 * rather than reconciling an optimistic local copy — the account is small
 * and the actions are rare, so a round trip after each one is simpler than
 * a second source of truth to keep in step.
 *
 * RM-333 (#511) adds the organisation half (AccountOrganisation.tsx): what
 * the role allows, the machines, connecting a new one, the repositories and
 * the agents — and the person's own sign-ins. Each of those sections loads
 * its own read, so one that fails, or a deployment that keeps no
 * organisation records, leaves the rest of the page standing.
 */

import { useEffect, useId, useState, type FormEvent } from "react";

import { Link, navigate, usePath } from "../../app/router";
import { ACCOUNT_AREAS, accountAreaOf, accountPath, type AccountArea } from "../../app/routes";
import {
  AgentsSection,
  MachinesSection,
  PrivilegesSection,
  RepositoriesSection,
} from "./AccountOrganisation";
import { MembersSection } from "./AccountMembers";
import { OrganisationSignInSection } from "./AccountSSO";
import { RecoveryCodesStep } from "./RecoveryCodesStep";
import { UnlockKeys } from "../unlock/UnlockKeys";
import { identifierText } from "../../components/common/styles";
import { AccountSection, CopyButton, SectionStatus, useSectionLoad, wordFor } from "./accountShared";
import {
  AuthRequestError,
  addPasskey,
  fetchAccount,
  fetchSessions,
  generateRecoveryCodes,
  realBrowser,
  removePasskey,
  renamePasskey,
  signOutOtherSessions,
  updateAccount,
  type AddPasskeyStep,
  type PasskeyKind,
  type WebAuthnBrowser,
} from "./client";
import { formatDate, formatDateTime } from "./format";
import { strings } from "./strings";
import type { Account, AccountPasskey } from "./types";
import {
  accountLayout,
  itemActions,
  itemFacts,
  itemList,
  itemMain,
  itemRow,
  itemTitle,
  settingAction,
  settingCard,
  settingName,
  settingRow,
  settingValue,
  stepItem,
  stepList,
  stepNumber,
  subHeading,
  areaBody,
  areaLeadText,
  areaLink,
  areaMenu,
  card,
  cell,
  columnHeader,
  currentBadge,
  degraded,
  fieldInput,
  fieldLabel,
  fieldStack,
  focusRing,
  mutedText,
  noticeBase,
  noticeBody,
  neutralPill,
  orgList,
  orgRow,
  pageHeading,
  pageIntro,
  primaryButton,
  proseText,
  rowHeader,
  secondaryButton,
  secondaryText,
  section,
  sectionHeading,
  srOnly,
  table,
  scrollingTablePanel,
} from "./styles";

export interface AccountPageProps {
  /** Injected for tests; defaults to the real browser. */
  readonly browser?: WebAuthnBrowser;
}

type Load =
  | { readonly status: "loading" }
  | { readonly status: "loaded"; readonly account: Account }
  | { readonly status: "failed"; readonly message: string };

/** `?notice=recovery-signin` on the very first render only — captured once
 * so stripping the query a moment later (below) does not make the banner
 * it names flash and vanish on its own redirect. */
function initialNoticeFlag(): boolean {
  return new URLSearchParams(window.location.search).get("notice") === "recovery-signin";
}

/** #485: what the organisation's sign-in reported on its way back here —
 * `?notice=sso-linked`, or `?sso=<reason>` worded from the catalogue only.
 * Captured once, like the recovery notice. */
function initialSSONotice(): { readonly text: string; readonly refused: boolean } | null {
  const params = new URLSearchParams(window.location.search);
  if (params.get("notice") === "sso-linked") return { text: strings.account.ssoLinkedNotice, refused: false };
  const reason = params.get("sso");
  if (reason === null) return null;
  return { text: strings.ssoReasons[reason] ?? strings.ssoReasons["internal"] ?? "", refused: true };
}

export function AccountPage({ browser = realBrowser() }: AccountPageProps) {
  const area = accountAreaOf(usePath()) ?? "profile";
  const [load, setLoad] = useState<Load>({ status: "loading" });
  const [showRecoverySignInNotice] = useState(initialNoticeFlag);
  const [ssoNotice] = useState(initialSSONotice);

  const reload = () => {
    void (async () => {
      try {
        const account = await fetchAccount();
        setLoad({ status: "loaded", account });
      } catch (err) {
        setLoad({
          status: "failed",
          message: err instanceof AuthRequestError ? err.message : strings.account.loadFailed,
        });
      }
    })();
  };

  useEffect(reload, []);

  // A refresh of /account?notice=… would otherwise show the banner again
  // forever; the state above already captured whether to show it once.
  useEffect(() => {
    // Each notice lands on the area it is about: a recovery sign-in on the
    // passkeys it asks for, an organisation's sign-in on its own page.
    if (showRecoverySignInNotice) navigate(accountPath("sign-in"), { replace: true });
    else if (ssoNotice !== null) navigate(accountPath("organisation"), { replace: true });
  }, [showRecoverySignInNotice, ssoNotice]);

  return (
    <div className={accountLayout}>
      <nav aria-label={strings.account.areaNav}>
        <ul className={areaMenu}>
          {ACCOUNT_AREAS.map((item) => (
            <li key={item}>
              <Link to={accountPath(item)} className={areaLink}>
                {strings.account.areas[item]}
              </Link>
            </li>
          ))}
        </ul>
      </nav>

      {/* A plain block: named after its heading it would be a second region
        * called "Machines" around the one the machines table is. */}
      <div className={areaBody}>
        <header className={pageIntro}>
          <h1 className={pageHeading}>
            {strings.account.areas[area]}
          </h1>
          <p className={areaLeadText}>{strings.account.areaLead[area]}</p>
        </header>

        {ssoNotice !== null && (
          <p
            role={ssoNotice.refused ? "alert" : "status"}
            className={ssoNotice.refused ? `${noticeBase} ${degraded}` : `${noticeBase} ${mutedText}`}
          >
            <span className={noticeBody}>{ssoNotice.text}</span>
          </p>
        )}

        {load.status === "loading" && <p className={proseText}>{strings.session.checking}</p>}

        {load.status === "failed" && (
          <p role="alert" className={`${noticeBase} ${degraded}`}>
            <span className={noticeBody}>{load.message}</span>
          </p>
        )}

        {load.status === "loaded" && (
          <AccountLoaded
            area={area}
            account={load.account}
            reload={reload}
            browser={browser}
            showRecoverySignInNotice={showRecoverySignInNotice}
          />
        )}
      </div>
    </div>
  );
}

function AccountLoaded({
  area,
  account,
  reload,
  browser,
  showRecoverySignInNotice,
}: {
  readonly area: AccountArea;
  readonly account: Account;
  readonly reload: () => void;
  readonly browser: WebAuthnBrowser;
  readonly showRecoverySignInNotice: boolean;
}) {
  const organisations = account.organisations;
  return (
    <>
      {showRecoverySignInNotice && (
        <p className={`${noticeBase} ${degraded}`}>
          <span className={noticeBody}>
            {strings.account.recoverySignInNotice} {account.recovery_codes_remaining}{" "}
            {strings.account.codesRemainingSuffix}
          </span>
        </p>
      )}

      {area === "profile" && (
        <>
          <ProfileSection account={account} reload={reload} />
          <PrivilegesSection organisations={organisations} />
        </>
      )}
      {area === "sign-in" && (
        <>
          <PasskeysSection account={account} reload={reload} browser={browser} />
          <RecoverySection account={account} reload={reload} browser={browser} />
          <SessionsSection />
        </>
      )}
      {area === "unlock" && <UnlockKeys organisations={organisations} browser={browser} />}
      {area === "machines" && (
        <>
          <MachinesSection organisations={organisations} browser={browser} />
          <RepositoriesSection multiOrg={organisations.length > 1} />
          <AgentsSection />
        </>
      )}
      {area === "members" && <MembersSection organisations={organisations} browser={browser} />}
      {area === "organisation" && (
        <OrganisationSignInSection
          organisations={organisations}
          signIns={account.sign_ins}
          browser={browser}
          reload={reload}
        />
      )}
    </>
  );
}

// ---------------------------------------------------------------------------
// Profile
// ---------------------------------------------------------------------------

type ProfilePhase =
  | { readonly status: "viewing" }
  | { readonly status: "editing"; readonly name: string }
  | { readonly status: "saving"; readonly name: string }
  | { readonly status: "failed"; readonly name: string; readonly message: string };

function ProfileSection({
  account,
  reload,
}: {
  readonly account: Account;
  readonly reload: () => void;
}) {
  const headingId = useId();
  const nameId = useId();
  const [phase, setPhase] = useState<ProfilePhase>({ status: "viewing" });
  const a = strings.account;

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (phase.status !== "editing") return;
    const name = phase.name.trim();
    setPhase({ status: "saving", name });
    try {
      await updateAccount(name);
      setPhase({ status: "viewing" });
      reload();
    } catch (err) {
      setPhase({
        status: "failed",
        name,
        message: err instanceof AuthRequestError ? err.message : a.loadFailed,
      });
    }
  };

  const editing = phase.status === "editing" || phase.status === "saving" || phase.status === "failed";

  return (
    <section aria-labelledby={headingId} className={settingCard}>
      {editing ? (
        <div className={settingRow}>
          <h2 id={headingId} className={srOnly}>
            {account.display_name}
          </h2>
          <form onSubmit={(e) => void submit(e)} className="col-span-full flex flex-col gap-3">
            <div className={fieldStack}>
              <label htmlFor={nameId} className={fieldLabel}>
                {a.nameLabel}
              </label>
              <input
                id={nameId}
                type="text"
                required
                autoComplete="off"
                value={phase.name}
                onChange={(event) => setPhase({ status: "editing", name: event.target.value })}
                className={`${fieldInput} ${focusRing} sm:max-w-sm`}
              />
            </div>
            <div className="flex gap-2">
              <button
                type="submit"
                disabled={phase.status === "saving"}
                className={`${primaryButton} ${focusRing}`}
              >
                {phase.status === "saving" ? a.saving : a.saveButton}
              </button>
              <button
                type="button"
                onClick={() => setPhase({ status: "viewing" })}
                className={`${secondaryButton} ${focusRing}`}
              >
                {a.cancelButton}
              </button>
            </div>
            {phase.status === "failed" && (
              <p role="alert" className={`${noticeBase} ${degraded}`}>
                <span className={noticeBody}>{phase.message}</span>
              </p>
            )}
          </form>
        </div>
      ) : (
        <div className={settingRow}>
          <span className={settingName}>{a.nameLabel}</span>
          <h2 id={headingId} className={`${settingValue} font-semibold break-words`}>
            {account.display_name}
          </h2>
          <button
            type="button"
            onClick={() => setPhase({ status: "editing", name: account.display_name })}
            className={`${secondaryButton} ${focusRing} ${settingAction}`}
          >
            {a.editNameButton}
          </button>
        </div>
      )}
      <div className={settingRow}>
        <span className={settingName}>{a.userIdLabel}</span>
        <code className={`${settingValue} ${identifierText} break-all text-ink-secondary`}>{account.user_id}</code>
        <CopyButton
          value={account.user_id}
          label={a.copyUserId}
          className={`${secondaryButton} ${focusRing} ${settingAction}`}
        />
      </div>
      <div className={settingRow}>
        <span className={settingName}>{a.memberSince}</span>
        <span className={settingValue}>{formatDate(account.created_at)}</span>
      </div>
      <div className={settingRow}>
        <span className={settingName}>{a.organisationLabel}</span>
        <div className={`${settingValue} ${orgList}`}>
          {account.organisations.length === 0 ? (
            <span className={secondaryText}>{a.noOrganisation}</span>
          ) : (
            account.organisations.map((org) => (
              <div key={org.id} className="flex flex-col gap-0.5">
                <span className={orgRow}>
                  <span className="font-medium text-ink">{org.name}</span>
                  <span className={neutralPill}>{wordFor(a.roles, org.role)}</span>
                </span>
                {org.operator && <span className={`text-body ${mutedText}`}>{a.operatorOrganisation}</span>}
              </div>
            ))
          )}
        </div>
      </div>
    </section>
  );
}

// ---------------------------------------------------------------------------
// Passkeys
// ---------------------------------------------------------------------------

type RowPhase =
  | { readonly status: "idle" }
  | { readonly status: "renaming"; readonly name: string }
  | { readonly status: "renaming-working"; readonly name: string }
  | { readonly status: "confirming-remove" }
  | { readonly status: "removing" }
  | { readonly status: "row-failed"; readonly message: string };

function PasskeysSection({
  account,
  reload,
  browser,
}: {
  readonly account: Account;
  readonly reload: () => void;
  readonly browser: WebAuthnBrowser;
}) {
  const headingId = useId();
  const [rows, setRows] = useState<Record<string, RowPhase>>({});
  const rowOf = (id: string): RowPhase => rows[id] ?? { status: "idle" };
  const setRow = (id: string, phase: RowPhase) => setRows((prev) => ({ ...prev, [id]: phase }));

  const lastOne = account.passkeys.length <= 1;

  const rename = async (passkey: AccountPasskey) => {
    const phase = rowOf(passkey.id);
    if (phase.status !== "renaming") return;
    const name = phase.name.trim();
    setRow(passkey.id, { status: "renaming-working", name });
    try {
      await renamePasskey(passkey.id, name);
      setRow(passkey.id, { status: "idle" });
      reload();
    } catch (err) {
      setRow(passkey.id, {
        status: "row-failed",
        message: err instanceof AuthRequestError ? err.message : strings.account.loadFailed,
      });
    }
  };

  const remove = async (passkey: AccountPasskey) => {
    setRow(passkey.id, { status: "removing" });
    try {
      await removePasskey(passkey.id, browser);
      setRow(passkey.id, { status: "idle" });
      reload();
    } catch (err) {
      setRow(passkey.id, {
        status: "row-failed",
        message: err instanceof AuthRequestError ? err.message : strings.account.removeFailed,
      });
    }
  };

  return (
    <section aria-labelledby={headingId} className={section}>
      <h2 id={headingId} className={sectionHeading}>
        {strings.account.passkeysHeading}
      </h2>

      <ul className={itemList}>
        {account.passkeys.map((passkey) => {
          const phase = rowOf(passkey.id);
          const renaming = phase.status === "renaming" || phase.status === "renaming-working";
          return (
            <li key={passkey.id} className={itemRow}>
              <div className={itemMain}>
                {renaming ? (
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      void rename(passkey);
                    }}
                    className="flex flex-wrap items-center gap-2"
                  >
                    <label htmlFor={`${passkey.id}-rename`} className={srOnly}>
                      {strings.account.passkeyNameHeader}
                    </label>
                    <input
                      id={`${passkey.id}-rename`}
                      type="text"
                      required
                      autoComplete="off"
                      value={phase.name}
                      onChange={(event) =>
                        setRow(passkey.id, { status: "renaming", name: event.target.value })
                      }
                      className={`${fieldInput} ${focusRing} min-w-[10rem] flex-1`}
                    />
                    <button
                      type="submit"
                      disabled={phase.status === "renaming-working"}
                      className={`${secondaryButton} ${focusRing}`}
                    >
                      {strings.account.saveButton}
                    </button>
                    <button
                      type="button"
                      onClick={() => setRow(passkey.id, { status: "idle" })}
                      className={`${secondaryButton} ${focusRing}`}
                    >
                      {strings.account.cancelButton}
                    </button>
                  </form>
                ) : (
                  <div className={itemTitle}>
                    <span>{passkey.name === "" ? strings.account.unnamedPasskey : passkey.name}</span>
                    {passkey.current && <span className={currentBadge}>{strings.account.currentDevice}</span>}
                  </div>
                )}
                <span className={itemFacts}>
                  {strings.account.passkeyFacts(
                    formatDate(passkey.created_at),
                    passkey.last_used_at === null ? null : formatDate(passkey.last_used_at),
                  )}
                </span>
                {phase.status === "row-failed" && (
                  <p role="alert" className={mutedText}>
                    {phase.message}
                  </p>
                )}
              </div>

              {phase.status === "confirming-remove" ? (
                <div className={itemActions}>
                  <span className={secondaryText}>{strings.account.removeConfirmPrompt}</span>
                  <button
                    type="button"
                    onClick={() => void remove(passkey)}
                    className={`${secondaryButton} ${focusRing}`}
                  >
                    {strings.account.removeConfirmButton}
                  </button>
                  <button
                    type="button"
                    onClick={() => setRow(passkey.id, { status: "idle" })}
                    className={`${secondaryButton} ${focusRing}`}
                  >
                    {strings.account.removeCancelButton}
                  </button>
                </div>
              ) : renaming ? null : (
                <div className={itemActions}>
                  <button
                    type="button"
                    onClick={() => setRow(passkey.id, { status: "renaming", name: passkey.name })}
                    className={`${secondaryButton} ${focusRing}`}
                  >
                    {strings.account.renameButton}
                  </button>
                  <button
                    type="button"
                    disabled={lastOne || phase.status === "removing"}
                    title={lastOne ? strings.account.removeLastTooltip : undefined}
                    onClick={() => setRow(passkey.id, { status: "confirming-remove" })}
                    className={`${secondaryButton} ${focusRing}`}
                  >
                    {phase.status === "removing" ? strings.account.removeWorking : strings.account.removeButton}
                  </button>
                </div>
              )}
            </li>
          );
        })}
      </ul>

      <AddPasskeySection account={account} reload={reload} browser={browser} />
    </section>
  );
}

// ---------------------------------------------------------------------------
// Add a passkey
// ---------------------------------------------------------------------------

type AddPhase =
  | { readonly status: "idle" }
  | { readonly status: "working"; readonly step: AddPasskeyStep | null }
  | { readonly status: "failed"; readonly message: string };

function defaultPasskeyName(count: number): string {
  return `Passkey ${count + 1}`;
}

function AddPasskeySection({
  account,
  reload,
  browser,
}: {
  readonly account: Account;
  readonly reload: () => void;
  readonly browser: WebAuthnBrowser;
}) {
  const nameId = useId();
  const nameHintId = useId();
  const [open, setOpen] = useState<PasskeyKind | null>(null);
  const [name, setName] = useState(() => defaultPasskeyName(account.passkeys.length));
  const openFor = (kind: PasskeyKind) => {
    setName(kind === "security_key" ? strings.account.addKeyDefaultName : defaultPasskeyName(account.passkeys.length));
    setOpen(kind);
  };
  const [phase, setPhase] = useState<AddPhase>({ status: "idle" });

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setPhase({ status: "working", step: null });
    try {
      await addPasskey(
        name.trim(),
        browser,
        undefined,
        (step) => setPhase({ status: "working", step }),
        open ?? "any",
      );
      setPhase({ status: "idle" });
      setOpen(null);
      setName(defaultPasskeyName(account.passkeys.length + 1));
      reload();
    } catch (err) {
      setPhase({ status: "failed", message: messageFor(err) });
    }
  };

  if (open === null) {
    return (
      <div className="flex flex-wrap items-center gap-3">
        <button type="button" onClick={() => openFor("any")} className={`${primaryButton} ${focusRing}`}>
          {strings.account.addOpenButton}
        </button>
        {/* FE-166: its own button, because a browser's passkey dialog keeps
          * the security key behind a second menu that people do not find. */}
        <button type="button" onClick={() => openFor("security_key")} className={`${secondaryButton} ${focusRing}`}>
          {strings.account.addKeyOpenButton}
        </button>
      </div>
    );
  }

  return (
    <div className={`${card} gap-3`}>
      <div className="flex flex-col gap-1">
        <h3 className={subHeading}>
          {open === "security_key" ? strings.account.addKeyOpenButton : strings.account.addOpenButton}
        </h3>
        <p className={itemFacts}>{strings.account.addStepsIntro}</p>
      </div>
      {/* FE-169: both prompts are named before either opens. The first is
        * the browser's own dialog and may be a QR code, which reads as the
        * wrong prompt to a person holding a security key. */}
      <ol aria-label={strings.account.addStepsLabel} className={stepList}>
        {(["confirm", "create"] as const).map((step, index) => {
          const current = phase.status === "working" && phase.step === step;
          return (
            <li key={step} aria-current={current ? "step" : undefined} className={stepItem}>
              <span aria-hidden="true" className={stepNumber}>
                {index + 1}
              </span>
              <span className="flex min-w-0 flex-col gap-0.5">
                <span className="font-medium text-ink">
                  {step === "confirm"
                    ? strings.account.addStepConfirm
                    : open === "security_key"
                      ? strings.account.addStepKey
                      : strings.account.addStepCreate}
                </span>
                <span className={itemFacts}>
                  {step === "confirm"
                    ? strings.account.addStepConfirmBody
                    : open === "security_key"
                      ? strings.account.addKeyHint
                      : strings.account.addStepCreateBody}
                </span>
              </span>
            </li>
          );
        })}
      </ol>
      <form onSubmit={(e) => void submit(e)} className="flex flex-wrap items-end gap-2">
        <div className={`${fieldStack} min-w-[12rem] flex-1 sm:max-w-xs`}>
          <label htmlFor={nameId} className={`text-body ${fieldLabel}`}>
            {strings.account.addNameLabel}
          </label>
          <input
            id={nameId}
            type="text"
            required
            autoComplete="off"
            aria-describedby={nameHintId}
            value={name}
            onChange={(event) => setName(event.target.value)}
            className={`${fieldInput} ${focusRing}`}
          />
        </div>
        <button
          type="submit"
          disabled={phase.status === "working"}
          className={`${primaryButton.replace("self-start", "self-end")} ${focusRing}`}
        >
          {phase.status === "working" ? strings.account.addWorking : strings.account.addButton}
        </button>
        <button
          type="button"
          onClick={() => {
            setOpen(null);
            setPhase({ status: "idle" });
          }}
          className={`${secondaryButton.replace("self-start", "self-end")} ${focusRing}`}
        >
          {strings.account.cancelButton}
        </button>
      </form>
      <span id={nameHintId} className={`text-body ${secondaryText}`}>
        {strings.account.addNameHint}
      </span>
      {phase.status === "working" && phase.step !== null && (
        <p role="status" className={`${noticeBase} ${mutedText}`}>
          <span className={noticeBody}>
            {phase.step === "confirm" ? strings.account.addWorkingConfirm : strings.account.addWorkingCreate}
          </span>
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

function messageFor(err: unknown): string {
  if (err instanceof AuthRequestError) return err.message;
  if (err instanceof Error && err.message.includes("passkey support")) {
    return strings.account.addUnsupported;
  }
  if (err instanceof Error && /abort|cancel/i.test(err.message)) {
    return strings.account.addCancelled;
  }
  return strings.account.addFailed;
}

// ---------------------------------------------------------------------------
// Recovery codes
// ---------------------------------------------------------------------------

type RecoveryPhase =
  | { readonly status: "idle" }
  | { readonly status: "confirming" }
  | { readonly status: "working" }
  | { readonly status: "codes"; readonly codes: string[] }
  | { readonly status: "failed"; readonly message: string };

function RecoverySection({
  account,
  reload,
  browser,
}: {
  readonly account: Account;
  readonly reload: () => void;
  readonly browser: WebAuthnBrowser;
}) {
  const headingId = useId();
  const [phase, setPhase] = useState<RecoveryPhase>({ status: "idle" });

  const generate = async () => {
    setPhase({ status: "working" });
    try {
      const result = await generateRecoveryCodes(browser);
      setPhase({ status: "codes", codes: [...result.codes] });
    } catch (err) {
      setPhase({
        status: "failed",
        message: err instanceof AuthRequestError ? err.message : strings.account.loadFailed,
      });
    }
  };

  return (
    <section aria-labelledby={headingId} className={section}>
      <h2 id={headingId} className={sectionHeading}>
        {strings.account.recoveryHeading}
      </h2>
      <div className={card}>
        {phase.status === "codes" ? (
          <RecoveryCodesStep
            codes={phase.codes}
            onContinue={() => {
              setPhase({ status: "idle" });
              reload();
            }}
          />
        ) : (
          <>
            <p className={proseText}>
              {account.recovery_codes_remaining} {strings.account.recoveryOf}
            </p>
            {phase.status === "confirming" ? (
              <div className="flex flex-wrap items-center gap-2">
                <span className={secondaryText}>{strings.account.regenerateConfirmPrompt}</span>
                <button
                  type="button"
                  onClick={() => void generate()}
                  className={`${secondaryButton} ${focusRing}`}
                >
                  {strings.account.regenerateConfirmButton}
                </button>
                <button
                  type="button"
                  onClick={() => setPhase({ status: "idle" })}
                  className={`${secondaryButton} ${focusRing}`}
                >
                  {strings.account.regenerateCancelButton}
                </button>
              </div>
            ) : (
              <button
                type="button"
                disabled={phase.status === "working"}
                onClick={() => setPhase({ status: "confirming" })}
                className={`${secondaryButton} ${focusRing}`}
              >
                {phase.status === "working" ? strings.account.regenerateWorking : strings.account.regenerateButton}
              </button>
            )}
            {phase.status === "failed" && (
              <p role="alert" className={`${noticeBase} ${degraded}`}>
                <span className={noticeBody}>{phase.message}</span>
              </p>
            )}
          </>
        )}
      </div>
    </section>
  );
}

// ---------------------------------------------------------------------------
// Sign-ins (RM-333, #511)
// ---------------------------------------------------------------------------

type SignOutPhase =
  | { readonly status: "idle" }
  | { readonly status: "working" }
  | { readonly status: "done"; readonly count: number }
  | { readonly status: "failed"; readonly message: string };

function SessionsSection() {
  const [load, reload] = useSectionLoad(fetchSessions);
  const [phase, setPhase] = useState<SignOutPhase>({ status: "idle" });
  const a = strings.account;
  const others = load.status === "loaded" ? load.data.filter((x) => !x.current).length : 0;

  const signOutOthers = async () => {
    setPhase({ status: "working" });
    try {
      const count = await signOutOtherSessions();
      setPhase({ status: "done", count });
      reload();
    } catch (err) {
      setPhase({
        status: "failed",
        message: err instanceof AuthRequestError ? err.message : a.sectionFailed,
      });
    }
  };

  return (
    <AccountSection heading={a.sessionsHeading} intro={a.sessionsIntro}>
      <SectionStatus load={load} />
      {load.status === "loaded" && (
        <>
          <div className={scrollingTablePanel}>
            <table className={table}>
              <caption className={srOnly}>{a.sessionsHeading}</caption>
              <thead>
                <tr>
                  <th scope="col" className={columnHeader}>
                    {a.sessionStartedHeader}
                  </th>
                  <th scope="col" className={columnHeader}>
                    {a.sessionMethodHeader}
                  </th>
                  <th scope="col" className={columnHeader}>
                    {a.sessionExpiresHeader}
                  </th>
                </tr>
              </thead>
              <tbody>
                {load.data.map((session) => (
                  <tr key={session.id}>
                    <th scope="row" className={`${rowHeader} whitespace-nowrap`}>
                      <span className="inline-flex flex-wrap items-center gap-2">
                        {formatDateTime(session.created_at)}
                        {session.current && <span className={currentBadge}>{a.thisBrowser}</span>}
                      </span>
                    </th>
                    <td className={`${cell} whitespace-nowrap`}>
                      {typeof session.organisation_sign_in === "string"
                        ? a.sessionOrganisation(session.organisation_sign_in)
                        : session.passkey_name === null
                          ? a.sessionRecoveryCode
                          : a.sessionPasskey(session.passkey_name)}
                    </td>
                    <td className={`${cell} whitespace-nowrap`}>{formatDateTime(session.expires_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              disabled={others === 0 || phase.status === "working"}
              onClick={() => void signOutOthers()}
              className={`${secondaryButton} ${focusRing}`}
            >
              {phase.status === "working" ? a.signOutOthersWorking : a.signOutOthers}
            </button>
            <span role="status" className={`text-body ${secondaryText}`}>
              {phase.status === "done"
                ? `${a.signedOutOthers} ${phase.count}`
                : others === 0
                  ? a.noOtherSessions
                  : ""}
            </span>
          </div>
          {phase.status === "failed" && (
            <p role="alert" className={`${noticeBase} ${degraded}`}>
              <span className={noticeBody}>{phase.message}</span>
            </p>
          )}
        </>
      )}
    </AccountSection>
  );
}
