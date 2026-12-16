import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";

import { Dialog } from "./Dialog";

describe("Dialog", () => {
  it("dialog_open_shows_title_description_and_footer", async () => {
    const onOpenChange = vi.fn();
    render(
      <Dialog
        open
        onOpenChange={onOpenChange}
        title="Abort this run?"
        description="No new attempts start."
        footer={<button type="button">Keep running</button>}
      >
        <p>body</p>
      </Dialog>,
    );
    const dialog = screen.getByRole("dialog", { name: "Abort this run?" });
    expect(dialog).toHaveAccessibleDescription("No new attempts start.");
    expect(screen.getByText("body")).toBeInTheDocument();
    await expectNoAxeViolations(dialog);
    await userEvent.keyboard("{Escape}");
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });

  it("dialog_without_description_or_footer_still_closes_with_the_button", async () => {
    const onOpenChange = vi.fn();
    render(<Dialog open onOpenChange={onOpenChange} title="Details" />);
    expect(screen.getByRole("dialog")).not.toHaveAttribute("aria-describedby");
    await userEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });

  it("dialog_closed_renders_nothing", () => {
    render(<Dialog open={false} onOpenChange={vi.fn()} title="Hidden" />);
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});
