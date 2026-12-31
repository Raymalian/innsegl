// SPDX-License-Identifier: Apache-2.0

/*
 * FE-179 (PROPOSED): a label is set in sentence case.
 *
 * doc 06 §5.4: "Sentence case everywhere." The catalogue already holds every
 * label in sentence case; the style must not set it in capitals afterwards.
 * One label style serves a filter's label, a table's column header and a
 * facts strip, so this is asserted where that style lives.
 */

import { describe, expect, it } from "vitest";

import { columnHeader, labelText } from "./styles";
import { attributionLabel, checkResultLabel } from "../verification/styles";

describe("FE-179 labels are set in sentence case", () => {
  it.each([
    ["the shared label", labelText],
    ["a table's column header", columnHeader],
    ["a check's result word", checkResultLabel],
    ["the attribution label", attributionLabel],
  ])("%s is not set in capitals or tracked open", (_name, classes) => {
    const set = classes.split(/\s+/);
    expect(set).not.toContain("uppercase");
    expect(set).not.toContain("tracking-label");
  });
});
