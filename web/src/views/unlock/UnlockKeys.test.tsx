// SPDX-License-Identifier: Apache-2.0

/*
 * FE-154 / FE-156, component half (#616): the account page's "Unlock keys"
 * section, the banner when the CA cannot sign, and the unlock page. The API
 * module is replaced; api.test.ts holds the ceremonies themselves.
 */

import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { WebAuthnBrowser } from "../auth/client";
import type { AccountOrganisation } from "../auth/types";
import * as api from "./api";
import { strings } from "./strings";
import { UnlockKeys } from "./UnlockKeys";
import { custodyChangedEvent } from "./CannotSignBanner";

vi.mock("./api", async (importOriginal) => {
  const real = await importOriginal<typeof import("./api")>();
  return {
    ...real,
    fetchUnlockKeys: vi.fn(),
    fetchCustodyStatus: vi.fn(),
    enrolUnlockKey: vi.fn(),
    revokeUnlockKey: vi.fn(),
    unlockCA: vi.fn(),
  };
});

const CHROME =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36";
const SAFARI =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15";

const browser: WebAuthnBrowser = {
  supported: true,
  publicKeyCredential: {
    parseCreationOptionsFromJSON: (j) => j as never,
    parseRequestOptionsFromJSON: (j) => j as never,
  },
  credentials: { create: async () => null, get: async () => null },
};

function org(role: string, operator = true): AccountOrganisation {
  return { id: "org-1", name: "example-org", role, operator, privileges: [] };
}

function key(overrides: Partial<api.UnlockKey>): api.UnlockKey {
  return {
    id: "k1",
    label: "Desk key",
    state: "active",
    mine: true,
    owner: "Dev Operator",
    custody_recipient: "age1custodyrecipientaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    custody_fingerprint: "SHA256:custodyfp",
    backup_recipient: "age1backup",
    backup_fingerprint: "SHA256:backupfp",
    created_at: "2026-10-01T00:00:00Z",
    last_used_at: null,
    revoked_at: null,
    ...overrides,
  };
}

const fetchKeys = vi.mocked(api.fetchUnlockKeys);
const fetchStatus = vi.mocked(api.fetchCustodyStatus);
const enrol = vi.mocked(api.enrolUnlockKey);
const revoke = vi.mocked(api.revokeUnlockKey);
const unlock = vi.mocked(api.unlockCA);

const SIGNING = { enabled: true, initialized: true, sealed: false, can_sign: true };
const LOCKED = { enabled: true, initialized: true, sealed: true, can_sign: false, reason: "the store is sealed" };

beforeEach(() => {
  fetchKeys.mockResolvedValue({ custody: { enabled: true, reachable: true }, keys: [key({})] });
  fetchStatus.mockResolvedValue(SIGNING);
  window.history.replaceState(null, "", "/account");
});

afterEach(() => {
  vi.clearAllMocks();
});

function renderKeys(role = "owner", userAgent = CHROME, operator = true) {
  return render(<UnlockKeys organisations={[org(role, operator)]} browser={browser} userAgent={userAgent} />);
}

describe("FE-154 the unlock-keys section", () => {
  it("FE-168: reads nothing for a member or outside the operator organisation, and says who manages the keys", () => {
    const { unmount } = renderKeys("member");
    expect(screen.getByText(strings.section.notYours)).toBeInTheDocument();
    expect(screen.queryByRole("button")).toBeNull();
    unmount();
    renderKeys("owner", CHROME, false);
    expect(screen.getByText(strings.section.notYours)).toBeInTheDocument();
    expect(fetchKeys).not.toHaveBeenCalled();
    expect(fetchStatus).not.toHaveBeenCalled();
  });

  it("FE-168: says who manages the keys when the API answers 403 or 404", async () => {
    fetchKeys.mockRejectedValue(new (await import("../auth/client")).AuthRequestError("no", 404));
    fetchStatus.mockRejectedValue(new (await import("../auth/client")).AuthRequestError("no", 404));
    const { container } = renderKeys("admin");
    await waitFor(() => expect(fetchKeys).toHaveBeenCalled());
    expect(await screen.findByText(strings.section.notYours)).toBeInTheDocument();
    expect(container.querySelector("button")).toBeNull();
  });

  it("lists each key with its state, and says how the first key is activated", async () => {
    fetchKeys.mockResolvedValue({
      custody: { enabled: true, reachable: true },
      keys: [
        key({ id: "k1", label: "Desk key", state: "pending" }),
        key({ id: "k2", label: "Safe key", state: "revoked", revoked_at: "2026-10-05T00:00:00Z" }),
      ],
    });
    renderKeys();
    // FE-165: one card row per key in a list, not a table.
    const list = await screen.findByRole("list", { name: strings.section.heading });
    const rows = within(list).getAllByRole("listitem");
    expect(rows).toHaveLength(2);
    expect(within(rows[0]!).getByText("Desk key")).toBeInTheDocument();
    expect(within(rows[0]!).getByText(strings.section.states["pending"]!)).toBeInTheDocument();
    expect(within(rows[0]!).getByText(/^Added .*, never used$/)).toBeInTheDocument();
    expect(within(rows[1]!).getByText(strings.section.states["revoked"]!)).toBeInTheDocument();
    // A revoked key has no revoke control.
    expect(within(rows[1]!).queryByRole("button", { name: strings.section.revokeButton })).toBeNull();
    expect(screen.queryByRole("table")).toBeNull();
    // No key is active: the operator-machine command, with the pending key's recipient.
    expect(screen.getByText(strings.section.activationNote)).toBeInTheDocument();
    expect(
      screen.getByText(strings.section.activationCommand(key({}).custody_recipient)),
    ).toBeInTheDocument();
  });

  it("FE-165: says what an unlock key is for before it lists any", async () => {
    renderKeys();
    const what = await screen.findByRole("region", { name: strings.section.whatHeading });
    const points = within(what).getAllByRole("listitem");
    expect(points.map((p) => within(p).getByRole("heading").textContent)).toEqual(
      strings.section.whatPoints.map((p) => p.title),
    );
    // The one thing people get wrong: it is not a way to sign in.
    expect(within(what).getByText(strings.section.notSignIn)).toBeInTheDocument();
    expect(within(what).getByRole("link", { name: strings.section.signInLink })).toHaveAttribute(
      "href",
      "/account/sign-in",
    );
  });

  it("FE-161: a pending key has its own steps, with its command at the step that is next", async () => {
    fetchKeys.mockResolvedValue({
      custody: { enabled: true, reachable: true },
      keys: [key({ id: "k1", label: "Desk key", state: "pending" })],
    });
    renderKeys();
    const heading = await screen.findByRole("heading", { name: strings.section.stepsHeadingFor("Desk key") });
    const steps = within(heading.closest("div")!.parentElement!).getAllByRole("listitem");
    expect(steps).toHaveLength(3);
    // Added is done; applying is next and carries the command and its copy button.
    expect(within(steps[0]!).getByText(strings.section.stepDone.trim())).toBeInTheDocument();
    expect(within(steps[1]!).getByText(strings.section.stepNext.trim())).toBeInTheDocument();
    expect(
      within(steps[1]!).getByText(strings.section.activationCommand(key({}).custody_recipient)),
    ).toBeInTheDocument();
    expect(within(steps[1]!).getByRole("button", { name: strings.section.copyCommand })).toBeInTheDocument();
  });

  it("FE-161: with no key yet the steps say what follows, and offer nothing to copy", async () => {
    fetchKeys.mockResolvedValue({ custody: { enabled: true, reachable: true }, keys: [] });
    renderKeys();
    expect(await screen.findByRole("heading", { name: strings.section.stepsHeading })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: strings.section.copyCommand })).toBeNull();
    // The three prompts of adding a key are spelled out before it starts.
    for (const prompt of strings.section.addPrompts) {
      expect(screen.getByText(prompt)).toBeInTheDocument();
    }
  });

  it("drops the activation note once a key is active", async () => {
    renderKeys();
    await screen.findByRole("list", { name: strings.section.heading });
    expect(screen.queryByText(strings.section.activationNote)).toBeNull();
  });

  it("says when custody is off or the custodian is not answering", async () => {
    fetchKeys.mockResolvedValue({ custody: { enabled: false, reachable: false }, keys: [] });
    renderKeys();
    expect(await screen.findByText(strings.section.custodyOff)).toBeInTheDocument();
    expect(screen.getByText(strings.section.empty)).toBeInTheDocument();
  });

  it("adds a security key and reloads the list", async () => {
    const user = userEvent.setup();
    enrol.mockResolvedValue(key({ id: "k3", label: "Travel key", state: "pending" }));
    renderKeys();
    const label = await screen.findByLabelText(strings.section.addLabel);
    await user.clear(label);
    await user.type(label, "Travel key");
    await user.click(screen.getByRole("button", { name: strings.section.addButton }));
    await waitFor(() => expect(enrol).toHaveBeenCalledWith("Travel key", browser));
    expect(await screen.findByText(strings.section.addedNotice)).toBeInTheDocument();
    expect(fetchKeys).toHaveBeenCalledTimes(2);
  });

  it("FE-156: a key or browser without PRF gets the fallback message", async () => {
    const user = userEvent.setup();
    enrol.mockRejectedValue(new api.NoPRFError("no prf"));
    renderKeys();
    await user.click(await screen.findByRole("button", { name: strings.section.addButton }));
    expect(await screen.findByText(strings.support.noPRF)).toBeInTheDocument();
  });

  it("FE-160: a failed prompt is named, and an unexpected error is shown as the browser gave it", async () => {
    const user = userEvent.setup();
    const add = async () => {
      await user.click(await screen.findByRole("button", { name: strings.section.addButton }));
    };
    renderKeys();

    enrol.mockRejectedValueOnce(new api.EnrolStepError("second-touch", "NotAllowedError", "NotAllowedError: timed out"));
    await add();
    expect(await screen.findByText(strings.support.stepClosed("second-touch"))).toBeInTheDocument();
    expect(strings.support.stepClosed("second-touch")).toMatch(/second/);

    enrol.mockRejectedValueOnce(new api.EnrolStepError("create", "InvalidStateError", "InvalidStateError: excluded"));
    await add();
    expect(await screen.findByText(strings.support.alreadyAdded)).toBeInTheDocument();

    enrol.mockRejectedValueOnce(new api.EnrolStepError("create", "UnknownError", "UnknownError: the key said no"));
    await add();
    expect(
      await screen.findByText(strings.support.stepFailed("create", "UnknownError: the key said no")),
    ).toBeInTheDocument();
    expect(strings.support.stepFailed("create", "UnknownError: the key said no")).toContain("UnknownError: the key said no");
  });

  it("FE-156: Safari is told to use Chrome, Edge or Firefox, and cannot start", async () => {
    renderKeys("owner", SAFARI);
    expect(await screen.findByText(strings.support.webkit)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: strings.section.addButton })).toBeDisabled();
  });

  it("revokes a key only after a confirmation", async () => {
    const user = userEvent.setup();
    revoke.mockResolvedValue(key({ state: "revoked" }));
    renderKeys();
    await user.click(await screen.findByRole("button", { name: strings.section.revokeButton }));
    expect(revoke).not.toHaveBeenCalled();
    expect(screen.getByText(strings.section.revokeConfirmPrompt)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: strings.section.revokeConfirmButton }));
    await waitFor(() => expect(revoke).toHaveBeenCalledWith("k1", browser));
    await waitFor(() => expect(fetchKeys).toHaveBeenCalledTimes(2));
  });
});

describe("FE-154 the unlock page", () => {
  // The banner itself is on every page now (CannotSignBanner.test.tsx,
  // FE-158); this section shows none of its own.
  it("shows no banner of its own, whatever the CA reports", async () => {
    fetchStatus.mockResolvedValue(LOCKED);
    renderKeys();
    await screen.findByRole("list", { name: strings.section.heading });
    expect(screen.queryByText(strings.banner.title)).toBeNull();
  });

  it("unlocks from the page ?unlock opens, and tells the banner", async () => {
    const user = userEvent.setup();
    window.history.replaceState(null, "", "/account/unlock?unlock");
    unlock.mockResolvedValue(SIGNING);
    const told = vi.fn();
    window.addEventListener(custodyChangedEvent, told);
    renderKeys();
    const page = await screen.findByRole("region", { name: strings.unlock.heading });
    await user.click(within(page).getByRole("button", { name: strings.unlock.button }));
    await waitFor(() => expect(unlock).toHaveBeenCalledWith(browser));
    expect(await screen.findByText(strings.unlock.done)).toBeInTheDocument();
    expect(told).toHaveBeenCalled();
    window.removeEventListener(custodyChangedEvent, told);
  });

  it("opens the unlock page from ?unlock in the address", async () => {
    window.history.replaceState(null, "", "/account/unlock?unlock");
    fetchStatus.mockResolvedValue(LOCKED);
    renderKeys();
    expect(await screen.findByRole("region", { name: strings.unlock.heading })).toBeInTheDocument();
  });

  it("FE-162: closing the unlock page stays on the Emergency unlock area", async () => {
    const user = userEvent.setup();
    window.history.replaceState(null, "", "/account/unlock?unlock");
    fetchStatus.mockResolvedValue(LOCKED);
    renderKeys();
    await screen.findByRole("region", { name: strings.unlock.heading });
    await user.click(screen.getByRole("button", { name: strings.unlock.close }));
    await waitFor(() => expect(window.location.pathname + window.location.search).toBe("/account/unlock"));
  });

  it("says when the material is not sealed to the key", async () => {
    const user = userEvent.setup();
    window.history.replaceState(null, "", "/account/unlock?unlock");
    unlock.mockRejectedValue(new api.NotSealedToThisKeyError("no"));
    renderKeys();
    await user.click(await screen.findByRole("button", { name: strings.unlock.button }));
    expect(await screen.findByText(strings.unlock.notSealed)).toBeInTheDocument();
  });

  it("FE-156: says when the key returned no PRF, and Safari cannot start", async () => {
    const user = userEvent.setup();
    window.history.replaceState(null, "", "/account/unlock?unlock");
    unlock.mockRejectedValue(new api.NoPRFError("no"));
    renderKeys();
    await user.click(await screen.findByRole("button", { name: strings.unlock.button }));
    expect(await screen.findByText(strings.support.noPRF)).toBeInTheDocument();
  });

  it("FE-156: Safari sees the browser note on the unlock page and no button to start", async () => {
    window.history.replaceState(null, "", "/account/unlock?unlock");
    fetchStatus.mockResolvedValue(LOCKED);
    renderKeys("owner", SAFARI);
    const page = await screen.findByRole("region", { name: strings.unlock.heading });
    expect(within(page).getByText(strings.support.webkit)).toBeInTheDocument();
    expect(within(page).getByRole("button", { name: strings.unlock.button })).toBeDisabled();
  });
});
