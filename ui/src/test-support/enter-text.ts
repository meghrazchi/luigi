import userEvent from "@testing-library/user-event";

/**
 * Puts `text` into a text field in one input event, as a paste does. Tests that do not test
 * typing use this instead of `userEvent.type`, which renders once per character and is slow on a
 * busy machine.
 */
export async function enterText(field: HTMLElement, text: string): Promise<void> {
  await userEvent.click(field);
  await userEvent.paste(text);
}
