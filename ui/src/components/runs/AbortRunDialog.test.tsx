import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";

import { AbortRunDialog } from "./AbortRunDialog";

describe("AbortRunDialog", () => {
  it("asks_first_and_confirms_or_keeps_running", async () => {
    const onOpenChange = vi.fn();
    const onConfirm = vi.fn();
    render(
      <AbortRunDialog
        open
        onOpenChange={onOpenChange}
        onConfirm={onConfirm}
        errorMessage="Run not found."
      />,
    );
    const dialog = screen.getByRole("dialog", { name: "Abort this run?" });
    expect(dialog).toHaveTextContent("You can't resume an aborted run.");
    expect(screen.getByRole("alert")).toHaveTextContent("Run not found.");
    await userEvent.click(screen.getByRole("button", { name: "Keep running" }));
    expect(onOpenChange).toHaveBeenCalledWith(false);
    await userEvent.click(screen.getByRole("button", { name: "Abort run" }));
    expect(onConfirm).toHaveBeenCalledTimes(1);
    await expectNoAxeViolations(document.body);
  });
});
