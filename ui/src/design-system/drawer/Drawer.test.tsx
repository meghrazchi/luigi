import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";

import { Drawer, DrawerClose } from "./Drawer";

describe("Drawer", () => {
  it("drawer_right_shows_the_title_as_heading_and_closes_with_escape", async () => {
    const onOpenChange = vi.fn();
    render(
      <Drawer open onOpenChange={onOpenChange} title="Filters">
        <p>filters</p>
      </Drawer>,
    );
    const drawer = screen.getByRole("dialog", { name: "Filters" });
    expect(drawer).toHaveClass("right-0");
    await expectNoAxeViolations(drawer);
    await userEvent.keyboard("{Escape}");
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });

  it("drawer_left_with_header_hides_the_title_visually_and_closes_from_the_header", async () => {
    const onOpenChange = vi.fn();
    render(
      <Drawer
        open
        onOpenChange={onOpenChange}
        side="left"
        title="Navigation"
        header={<DrawerClose>Close navigation menu</DrawerClose>}
      >
        <p>links</p>
      </Drawer>,
    );
    expect(screen.getByRole("dialog", { name: "Navigation" })).toHaveClass("left-0");
    expect(screen.getByText("Navigation")).toHaveClass("sr-only");
    await userEvent.click(screen.getByRole("button", { name: "Close navigation menu" }));
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });
});
