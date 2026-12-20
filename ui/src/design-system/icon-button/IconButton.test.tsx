import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";

import { TooltipProvider } from "../tooltip/Tooltip";
import { IconButton } from "./IconButton";

describe("IconButton", () => {
  it("icon_button_has_its_label_as_name_and_calls_the_handler", async () => {
    const onClick = vi.fn();
    const { container } = render(
      <TooltipProvider>
        <IconButton icon="search" label="Search (Ctrl+K)" onClick={onClick} />
      </TooltipProvider>,
    );
    const button = screen.getByRole("button", { name: "Search (Ctrl+K)" });
    expect(button).toHaveClass("rounded-full");
    await userEvent.click(button);
    expect(onClick).toHaveBeenCalledOnce();
    await expectNoAxeViolations(container);
  });

  it("icon_button_square_uses_the_default_radius", () => {
    render(
      <TooltipProvider>
        <IconButton icon="close" label="Close navigation menu" shape="square" />
      </TooltipProvider>,
    );
    expect(screen.getByRole("button", { name: "Close navigation menu" })).toHaveClass("rounded");
  });
});
