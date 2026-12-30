// SPDX-License-Identifier: Apache-2.0

/*
 * #445 (ADR-0062's accounts amendment) — the account page's own axe pass and
 * keyboard walkthrough, doc 07's FE-009 pattern applied to the profile,
 * passkeys table, add-a-passkey form and recovery-codes section.
 *
 * RM-333 (#511) adds the organisation sections, the minted-token panel,
 * the sign-ins and the header's account menu. The fixtures live in
 * tests/support/account-mocks.ts, shared with the visual suite.
 */

import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Locator, type Page } from "@playwright/test";

import { installAccountMocks, installFakePasskey } from "../support/account-mocks";

/** FE-162: the account page is six areas. Each is opened on its own, and
 * waited for by the last thing it loads. */
const AREAS: readonly { readonly path: string; readonly heading: string; readonly loaded: (page: Page) => Locator }[] = [
  { path: "/account", heading: "Profile", loaded: (page) => page.getByRole("button", { name: "Copy user ID" }) },
  { path: "/account/sign-in", heading: "Sign-in", loaded: (page) => page.getByText("This browser") },
  { path: "/account/unlock", heading: "Emergency unlock", loaded: (page) => page.getByRole("heading", { name: "Emergency unlock" }) },
  { path: "/account/machines", heading: "Machines", loaded: (page) => page.getByRole("link", { name: "claude-code" }) },
  { path: "/account/members", heading: "Members", loaded: (page) => page.getByRole("heading", { name: "Members", level: 1 }) },
  { path: "/account/organisation", heading: "Organisation", loaded: (page) => page.getByRole("heading", { name: "Organisation", level: 1 }) },
];

for (const area of AREAS) {
  test(`RM-279: the account page's ${area.heading} area has no WCAG 2.1 AA violations`, async ({ page }) => {
    await installAccountMocks(page);
    await page.goto(area.path);
    await expect(page.getByRole("heading", { name: area.heading, level: 1 })).toBeVisible();
    await expect(area.loaded(page)).toBeVisible();
    // The menu marks the open area for a screen reader, not by colour alone.
    await expect(
      page.getByRole("navigation", { name: "Account pages" }).getByRole("link", { name: area.heading }),
    ).toHaveAttribute("aria-current", "page");

    const results = await new AxeBuilder({ page })
      .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
      .analyze();
    expect(
      results.violations,
      results.violations.map((v) => `${v.id}: ${v.help} (${v.nodes.length} node(s))`).join("\n"),
    ).toEqual([]);
  });
}

const KEYBOARD_TARGETS: Readonly<Record<string, (page: Page) => Locator[]>> = {
  "/account": (page) => [
    page.getByRole("link", { name: "Emergency unlock" }),
    page.getByRole("button", { name: "Change name" }),
    page.getByRole("button", { name: "Copy user ID" }),
  ],
  "/account/machines": (page) => [
    page.getByRole("button", { name: "Revoke" }).first(),
    page.getByRole("radio", { name: /Workstation/ }),
    page.getByRole("button", { name: "Continue with passkey" }),
    page.getByRole("link", { name: "github.com/example/app" }),
    page.getByRole("link", { name: "claude-code" }),
  ],
  "/account/sign-in": (page) => [
    page.getByRole("button", { name: "Rename" }).first(),
    page.getByRole("button", { name: "Remove" }).first(),
    page.getByRole("button", { name: "Add a passkey" }),
    page.getByRole("button", { name: "Add a security key" }),
    page.getByRole("button", { name: "Generate new codes" }),
    page.getByRole("button", { name: "Sign out other sign-ins" }),
  ],
};

for (const [path, targetsOf] of Object.entries(KEYBOARD_TARGETS)) {
  test(`RM-279: every control on ${path} is keyboard-reachable with a visible focus ring`, async ({ page }) => {
    await installAccountMocks(page);
    await page.goto(path);
    const area = AREAS.find((a) => a.path === path)!;
    await expect(area.loaded(page)).toBeVisible();

    for (const target of targetsOf(page)) {
      await target.focus();
      await expect(target).toBeFocused();
      const outline = await target.evaluate((el) => getComputedStyle(el).outlineStyle);
      expect(outline, `${await target.textContent()} painted no visible outline`).not.toBe("none");
    }
  });
}

test("RM-333: the header's account menu opens from the keyboard, has no violations open, and reaches /account", async ({
  page,
}) => {
  await installAccountMocks(page);
  await page.goto("/");
  const menuButton = page.getByRole("button", { name: "Dev Operator" });
  await expect(menuButton).toHaveAttribute("aria-haspopup", "menu");
  await menuButton.focus();
  await page.keyboard.press("ArrowDown");
  const accountItem = page.getByRole("menuitem", { name: "Account" });
  await expect(accountItem).toBeFocused();
  await expect(page.getByRole("menuitem", { name: "Sign out" })).toBeVisible();

  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(
    results.violations,
    results.violations.map((v) => `${v.id}: ${v.help} (${v.nodes.length} node(s))`).join("\n"),
  ).toEqual([]);

  await page.keyboard.press("Escape");
  await expect(menuButton).toBeFocused();
  await menuButton.click();
  await page.getByRole("menuitem", { name: "Account" }).click();
  await expect(page.getByRole("heading", { name: "Profile", level: 1 })).toBeVisible();
});

test("RM-333: the minted enrolment token and its command have no violations", async ({ page }) => {
  await installFakePasskey(page);
  await installAccountMocks(page);
  await page.goto("/account/machines");
  await page.getByRole("button", { name: "Continue with passkey" }).click();
  await expect(page.getByRole("button", { name: "Copy command" })).toBeVisible();

  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(
    results.violations,
    results.violations.map((v) => `${v.id}: ${v.help} (${v.nodes.length} node(s))`).join("\n"),
  ).toEqual([]);
});
