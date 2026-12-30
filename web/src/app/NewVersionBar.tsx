// SPDX-License-Identifier: Apache-2.0

// The "a newer version is ready" bar (FE-172).
//
// A tab opened before an update keeps running the dashboard it loaded: the
// page is one document and never asks for itself again. This asks the server
// for that document now and then, and when the reader comes back to the tab,
// and compares the entry script it names with the one this tab loaded. Every
// build names its entry by content, so a different name is a different build.
// It offers a reload and never reloads on its own: a reader may be half way
// through a form.

import { useEffect, useState } from "react";

import { noticeBase, noticeBody, noticeTitle, neutralSurface } from "../components/common/styles";
import { focusRing, secondaryButton } from "../views/auth/styles";
import { useStrings } from "./i18n";

/** How often an open tab asks. The page is small and is not cached. */
export const CHECK_EVERY_MS = 5 * 60 * 1000;

/** The entry script a dashboard page names, or null when it names none. */
export function entryOf(doc: Document): string | null {
  const script = doc.querySelector('script[type="module"][src]');
  const src = script?.getAttribute("src") ?? "";
  if (src === "") return null;
  try {
    return new URL(src, "http://dashboard.invalid").pathname;
  } catch {
    return null;
  }
}

/** The entry script the server serves now, or null when it cannot be told. */
async function servedEntry(): Promise<string | null> {
  try {
    const res = await fetch("/", { cache: "no-store", credentials: "same-origin" });
    if (!res.ok) return null;
    return entryOf(new DOMParser().parseFromString(await res.text(), "text/html"));
  } catch {
    return null;
  }
}

export function NewVersionBar({ reload = () => window.location.reload() }: { reload?: () => void }) {
  const strings = useStrings();
  const [ready, setReady] = useState(false);

  useEffect(() => {
    const loaded = entryOf(document);
    if (loaded === null) return;
    let live = true;
    const check = () => {
      void servedEntry().then((served) => {
        if (live && served !== null && served !== loaded) setReady(true);
      });
    };
    const onVisible = () => {
      if (document.visibilityState === "visible") check();
    };
    const timer = window.setInterval(check, CHECK_EVERY_MS);
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      live = false;
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, []);

  if (!ready) return null;
  const copy = strings.labels.newVersion;
  return (
    <div
      role="status"
      className={`${noticeBase} ${neutralSurface} mx-auto mt-4 w-[calc(100%-2rem)] max-w-content flex-wrap items-center justify-between border`}
    >
      <div className={noticeBody}>
        <p className={noticeTitle}>{copy.title}</p>
        <p>{strings.sentences.newVersion}</p>
      </div>
      <button type="button" className={`${secondaryButton} ${focusRing}`} onClick={reload}>
        {copy.action}
      </button>
    </div>
  );
}
