import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";

import { CopyButton } from "./CopyButton";

function setClipboard(value: unknown) {
  Object.defineProperty(globalThis.navigator, "clipboard", { value, configurable: true });
}

describe("CopyButton", () => {
  it("copy_button_writes_the_text_and_says_copied", async () => {
    const writeText = vi.fn(() => Promise.resolve());
    const { container } = render(<CopyButton text="9c41e2" what="plan hash" />);
    setClipboard({ writeText });
    await userEvent.click(screen.getByRole("button", { name: "Copy plan hash" }));
    expect(writeText).toHaveBeenCalledWith("9c41e2");
    expect(await screen.findByText("Copied")).toBeInTheDocument();
    await expectNoAxeViolations(container);
  });

  it("copy_button_reports_a_refused_or_missing_clipboard", async () => {
    render(<CopyButton text="x1" what="value" />);
    setClipboard({ writeText: () => Promise.reject(new Error("denied")) });
    await userEvent.click(screen.getByRole("button", { name: "Copy value" }));
    expect(await screen.findByText(/Copy failed/)).toBeInTheDocument();
    setClipboard(undefined);
    await userEvent.click(screen.getByRole("button", { name: "Copy value" }));
    expect(screen.getByText(/Copy failed/)).toBeInTheDocument();
  });
});
