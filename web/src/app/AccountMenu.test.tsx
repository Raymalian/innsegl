// SPDX-License-Identifier: Apache-2.0

/*
 * FE-176 (PROPOSED for doc 07, #855): the account menu in the header.
 *
 * It was a line of small text that opened two small items. The trigger is
 * now a control at full touch height, and the menu says who is signed in and
 * keeps Sign out apart from the way to the account pages.
 */

import { fireEvent, render, screen, within } from "@testing-library/react";

import { AccountMenu } from "./SignOutControl";

function open() {
  render(<AccountMenu displayName="Dev Operator" onSignedOut={() => {}} />);
  const trigger = screen.getByRole("button", { name: /Dev Operator/ });
  fireEvent.click(trigger);
  return { trigger, menu: screen.getByRole("menu", { name: "Account menu" }) };
}

describe("FE-176 the account menu", () => {
  it("opens from a control at full touch height, not a line of small text", () => {
    const { trigger } = open();
    expect(trigger.className).toContain("min-h-[2.75rem]");
    expect(trigger.className).not.toContain("text-micro");
  });

  it("says who is signed in, above its items", () => {
    const { menu } = open();
    const who = within(menu).getByTestId("account-menu-who");
    expect(who).toHaveTextContent("Signed in as");
    expect(who).toHaveTextContent("Dev Operator");
    expect(who).not.toHaveAttribute("role", "menuitem");
  });

  it("gives each item full touch height", () => {
    const { menu } = open();
    const items = within(menu).getAllByRole("menuitem");
    expect(items.map((i) => i.textContent)).toEqual(["Account", "Sign out"]);
    for (const item of items) expect(item.className).toContain("min-h-[2.75rem]");
  });

  it("keeps Sign out apart from the way to the account pages", () => {
    const { menu } = open();
    const separator = within(menu).getByRole("separator");
    const [account, signOut] = within(menu).getAllByRole("menuitem");
    expect(account!.compareDocumentPosition(separator) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(separator.compareDocumentPosition(signOut!) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });
});
