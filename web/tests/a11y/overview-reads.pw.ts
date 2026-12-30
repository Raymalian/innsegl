// SPDX-License-Identifier: Apache-2.0

/*
 * FE-173 — in a real browser: the overview shows its counts while the runs
 * index is still answering, says what is still out, and fills it in.
 */

import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

import { installApiMocks } from "../support/mock-routes";

const SHOTS = process.env["INNSEGL_SHOTS_DIR"];

test("FE-173: the overview shows its counts before the runs index answers", async ({ page }) => {
  await installApiMocks(page);
  let release: () => void = () => undefined;
  const held = new Promise<void>((resolve) => {
    release = resolve;
  });
  // Registered after the shared mocks, so it is asked first.
  await page.route("**/api/v1/runs?*", async (route) => {
    await held;
    await route.fallback();
  });

  await page.goto("/");
  await expect(page.getByTestId("metric-active-agents")).toBeVisible();
  await expect(page.getByTestId("metric-runs-today")).toContainText("Counting");
  const recent = page.getByRole("region", { name: "Recent runs" });
  await expect(recent).toContainText("Loading the recent runs");

  const scan = await new AxeBuilder({ page }).analyze();
  expect(scan.violations.map((v) => v.id)).toEqual([]);
  if (SHOTS) await page.screenshot({ path: `${SHOTS}/overview-pending.png`, fullPage: true });

  release();
  await expect(page.getByTestId("metric-runs-today")).not.toContainText("Counting");
  await expect(recent).not.toContainText("Loading the recent runs");
  if (SHOTS) await page.screenshot({ path: `${SHOTS}/overview-loaded.png`, fullPage: true });
});
