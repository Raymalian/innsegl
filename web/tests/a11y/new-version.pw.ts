// SPDX-License-Identifier: Apache-2.0

/*
 * FE-172 — the "a newer version is ready" bar, in a real browser: it appears
 * when the server's page names another build than the tab loaded, it fits a
 * phone, and its button reloads the page.
 */

import { expect, test } from "@playwright/test";

import { installAccountMocks } from "../support/account-mocks";

const SHOTS = process.env["INNSEGL_SHOTS_DIR"];

for (const size of [
  { name: "desktop", width: 1440, height: 900 },
  { name: "phone", width: 390, height: 844 },
] as const) {
  test(`FE-172: a tab older than the server offers a reload (${size.name})`, async ({ page }) => {
    await page.setViewportSize({ width: size.width, height: size.height });
    await installAccountMocks(page);
    await page.goto("/account");
    await expect(page.getByRole("button", { name: "Copy user ID" })).toBeVisible();
    await expect(page.getByRole("status").filter({ hasText: "newer version" })).toHaveCount(0);

    // From here the server's page names another build. Only the bar's own
    // question is answered this way; a real navigation still gets the page.
    await page.route("**/", async (route) => {
      if (route.request().resourceType() !== "fetch") return route.fallback();
      await route.fulfill({
        status: 200,
        contentType: "text/html",
        body: '<!doctype html><html><body><script type="module" src="/assets/index-NEWER.js"></script></body></html>',
      });
    });
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));

    const bar = page.getByRole("status").filter({ hasText: "A newer version of the dashboard is ready" });
    await expect(bar).toBeVisible();
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(overflow, "the page scrolls sideways with the bar shown").toBeLessThanOrEqual(0);
    if (SHOTS) await page.screenshot({ path: `${SHOTS}/new-version-${size.name}.png` });

    const reloaded = page.waitForEvent("load");
    await bar.getByRole("button", { name: "Reload" }).click();
    await reloaded;
  });
}
