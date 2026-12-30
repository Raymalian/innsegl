// SPDX-License-Identifier: Apache-2.0

import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { ThemeToggle } from "./ThemeToggle";
import { THEME_PREFERENCES } from "./theme";

describe("FE-171 the theme control", () => {
  it("gives each of its three choices a full-size target", () => {
    render(<ThemeToggle />);
    const radios = screen.getAllByRole("radio");
    expect(radios).toHaveLength(THEME_PREFERENCES.length);
    for (const radio of radios) {
      const target = radio.closest("label")!;
      expect(target.className).toContain("min-h-[2.75rem]");
      expect(target.className).toContain("min-w-[2.75rem]");
    }
  });
});
