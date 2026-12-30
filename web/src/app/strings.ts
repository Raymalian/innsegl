// SPDX-License-Identifier: Apache-2.0

// Every user-visible string in the dashboard shell.
//
// doc 06 §6.3: "English-first; all strings externalized from components so
// translation is possible. No text baked into images." That is the acceptance
// criterion for this issue, and it is worth being precise about what it buys.
// A translator needs one file. But the larger dividend is that doc 06 §6.1's
// voice rules and §5.4's casing rule stop being things a reviewer has to hold
// in their head:
//
//   §6.1 — "Banned vocabulary: 'successfully,' 'seamless,' 'trusted by,'
//   exclamation marks in system copy."
//   §5.4 — "Sentence case everywhere. Labels without terminal punctuation;
//   helper text with it."
//
// With every string in one place those are checkable on every commit, and
// FE-019 checks them. That is why the catalogue is split into `labels` and
// `sentences` rather than grouped only by feature: the split is what makes
// §5.4's two halves distinguishable to a machine.
//
// FE-020 checks the other direction — that no component holds a user-visible
// literal — by parsing the shell's TSX and refusing JSX text and visible
// attributes. A rule enforced only by review is the thing this project keeps
// finding broken.

export const en = {
  labels: {
    app: {
      /** doc 06's preamble: "Product name in UI chrome: Innsegl (wordmark
       * only; no logo requirement for Phase 4)." Not translatable copy. */
      name: "Innsegl",
      skipToContent: "Skip to main content",
    },
    nav: {
      /** The accessible name of the navigation landmark (doc 06 §3). */
      region: "Views",
    },
    header: {
      /** The header slot doc 06 §3.1 reserves for the anchoring heartbeat.
       * The heartbeat itself belongs to RM-044; the shell owns the landmark. */
      anchoring: "Anchoring",
      /** RM-260/RM-261 (ADR-0062): the sign-out control beside ThemeToggle,
       * in the header. */
      /** The group holding the account name and sign-out. */
      account: "Account",
      /** RM-333 (#511): the account name opens a menu; these are its items. */
      accountMenu: "Account menu",
      /** FE-176: above the menu's items, with the name under it. */
      signedInAs: "Signed in as",
      accountPage: "Account",
      signOut: "Sign out",
      signOutWorking: "Signing out",
      /** RM-307 (#486): which organisation's runs every view shows. */
      organisation: "Organisation",
      allOrganisations: "All organisations",
    },
    views: {
      overview: "Overview",
      runs: "Runs",
      run: "Run detail",
      /** RM-332: every repository the ledger holds. */
      repos: "Repositories",
      repo: "Repository",
      agentType: "Agent types",
      verify: "Verify a commit",
      /** RM-330: every alert, open and resolved, grouped by what raised it. */
      alerts: "Alerts",
      /** ADR-0054: one alert, opened from the alerts page or the header's
       * notification menu. */
      alert: "Alert",
    },
    /** FE-172: shown when the server serves a newer build than this tab. */
    newVersion: {
      title: "A newer version of the dashboard is ready",
      action: "Reload",
    },
    theme: {
      region: "Theme",
      system: "Follow the system",
      light: "Light",
      dark: "Dark",
    },
    notFound: {
      heading: "Page not found",
    },
    names: {
      /** ADR-0080: a repository or branch whose name was erased. Shown with
       * a short form of its pseudonym, never as a blank. */
      erased: "Name erased",
    },
  },
  sentences: {
    /** FE-172: the line under the newer-version bar's title. */
    newVersion: "This tab is still showing the older one. Reload to get the new one.",
    placeholder: {
      unbuilt: "This view is not built yet.",
      /** doc 06 P2: a placeholder must never be mistakable for evidence. */
      notEvidence: "Nothing on this page is data from the ledger.",
    },
    notFound: {
      body: "No address matches this link. Check it, or start from the overview.",
    },
  },
} as const;

export type Strings = typeof en;

/** The separator between a view name and the product name in the document
 * title. Punctuation rather than copy, so it is not in the catalogue and not
 * subject to FE-019's casing rules — but it is still out of the components. */
const TITLE_SEPARATOR = " · ";

/**
 * The document title for a view. Shareability (doc 06 §7) is mostly a property
 * of the URL, but a browser tab and a bookmark are named by this.
 */
export function documentTitle(viewLabel: string, strings: Strings = en): string {
  return `${viewLabel}${TITLE_SEPARATOR}${strings.labels.app.name}`;
}

export type StringTree = { readonly [key: string]: string | StringTree };

/**
 * Every leaf of a catalogue as a `[dotted.key, value]` pair. FE-019 walks this
 * rather than a hand-written list, so a string added tomorrow is checked
 * tomorrow without anybody remembering to add it to the gate.
 */
export function flattenStrings(
  tree: StringTree,
  prefix = "",
): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  for (const [key, value] of Object.entries(tree)) {
    const path = prefix === "" ? key : `${prefix}.${key}`;
    if (typeof value === "string") {
      out.push([path, value]);
    } else {
      out.push(...flattenStrings(value, path));
    }
  }
  return out;
}
