// SPDX-License-Identifier: Apache-2.0

import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { CHECK_EVERY_MS, NewVersionBar, entryOf } from "./NewVersionBar";

const page = (entry: string) =>
  `<!doctype html><html><head></head><body><div id="root"></div>` +
  `<script type="module" src="${entry}"></script></body></html>`;

/** Puts the entry script a built page carries into this document. */
function loadedAs(entry: string) {
  const script = document.createElement("script");
  script.type = "module";
  script.src = entry;
  script.dataset.testEntry = "";
  document.body.appendChild(script);
}

function serverNowServes(entry: string) {
  return vi.fn(async () => new Response(page(entry), { status: 200, headers: { "Content-Type": "text/html" } }));
}

// FE-172 (PROPOSED for doc 07): a tab opened before an update keeps running
// the old dashboard, and nothing told its reader. The dashboard now asks the
// server which build it serves and offers a reload when that is not the one
// loaded.
describe("FE-172 the dashboard says when a newer version is ready", () => {
  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    document.querySelectorAll("script[data-test-entry]").forEach((s) => s.remove());
  });

  it("reads the entry script of a page", () => {
    const doc = new DOMParser().parseFromString(page("/assets/index-AAAA.js"), "text/html");
    expect(entryOf(doc)).toBe("/assets/index-AAAA.js");
  });

  it("stays out of the way while the server serves the build that is loaded", async () => {
    loadedAs("/assets/index-AAAA.js");
    const fetchMock = serverNowServes("/assets/index-AAAA.js");
    vi.stubGlobal("fetch", fetchMock);
    render(<NewVersionBar />);
    await act(() => vi.advanceTimersByTimeAsync(CHECK_EVERY_MS + 1));
    expect(fetchMock).toHaveBeenCalled();
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("offers a reload once the server serves another build", async () => {
    loadedAs("/assets/index-AAAA.js");
    const fetchMock = serverNowServes("/assets/index-BBBB.js");
    vi.stubGlobal("fetch", fetchMock);
    const reload = vi.fn();
    render(<NewVersionBar reload={reload} />);
    await act(() => vi.advanceTimersByTimeAsync(CHECK_EVERY_MS + 1));

    const bar = await screen.findByRole("status");
    expect(bar.textContent).toContain("A newer version of the dashboard is ready");
    // Asked of the server itself, never of a cache.
    expect(fetchMock.mock.calls[0]).toEqual(["/", { cache: "no-store", credentials: "same-origin" }]);

    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    const button = screen.getByRole("button", { name: "Reload" });
    expect(button.className).toContain("min-h-[2.75rem]");
    await user.click(button);
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it("checks when the reader comes back to the tab, without waiting", async () => {
    loadedAs("/assets/index-AAAA.js");
    const fetchMock = serverNowServes("/assets/index-BBBB.js");
    vi.stubGlobal("fetch", fetchMock);
    render(<NewVersionBar />);
    expect(fetchMock).not.toHaveBeenCalled();
    await act(async () => {
      document.dispatchEvent(new Event("visibilitychange"));
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(await screen.findByRole("status")).toBeTruthy();
  });

  it("says nothing when the server cannot be asked", async () => {
    loadedAs("/assets/index-AAAA.js");
    const fetchMock = vi.fn(async () => {
      throw new TypeError("offline");
    });
    vi.stubGlobal("fetch", fetchMock);
    render(<NewVersionBar />);
    await act(() => vi.advanceTimersByTimeAsync(CHECK_EVERY_MS + 1));
    expect(fetchMock).toHaveBeenCalled();
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("says nothing when the answer is not the dashboard's page", async () => {
    loadedAs("/assets/index-AAAA.js");
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("<html><body>Bad gateway</body></html>", { status: 502 })),
    );
    render(<NewVersionBar />);
    await act(() => vi.advanceTimersByTimeAsync(CHECK_EVERY_MS + 1));
    expect(screen.queryByRole("status")).toBeNull();
  });
});
