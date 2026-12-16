import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import { renderWithProviders } from "@/test-support/render";

import { MobileNavigationDrawer } from "./MobileNavigationDrawer";

describe("MobileNavigationDrawer", () => {
  it("mobile_drawer_lists_sections_with_current_and_closes_on_link", async () => {
    const onOpenChange = vi.fn();
    renderWithProviders(
      <MobileNavigationDrawer
        open
        onOpenChange={onOpenChange}
        currentSection="overview"
        displayName="Local user"
        modeLabel="Sandbox · Local"
        badgeCounts={{ findings: 31 }}
        newRun={{ label: "New Sandbox Run", href: "/runs/new/" }}
      />,
    );
    const drawer = screen.getByRole("dialog", { name: "Navigation menu" });
    const navigation = within(drawer).getByRole("navigation", { name: "Mobile navigation" });
    expect(within(navigation).getAllByRole("link")).toHaveLength(7);
    expect(within(navigation).getByRole("link", { name: /Overview/ })).toHaveAttribute(
      "aria-current",
      "page",
    );
    expect(within(navigation).getByRole("link", { name: /Findings/ })).toHaveTextContent("31");
    expect(within(drawer).getByText("Sandbox · Local")).toBeInTheDocument();
    await expectNoAxeViolations(drawer);
    await userEvent.click(within(drawer).getByRole("link", { name: "New Sandbox Run" }));
    await userEvent.click(within(navigation).getByRole("link", { name: /Runs/ }));
    expect(onOpenChange).toHaveBeenCalledTimes(2);
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });

  it("mobile_drawer_without_new_run_and_badges_has_only_navigation", async () => {
    const onOpenChange = vi.fn();
    renderWithProviders(
      <MobileNavigationDrawer
        open
        onOpenChange={onOpenChange}
        currentSection={undefined}
        displayName="Local user"
        modeLabel="Sandbox · Local"
      />,
    );
    expect(screen.queryByRole("link", { name: "New Sandbox Run" })).toBeNull();
    expect(screen.queryByRole("link", { current: "page" })).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Close navigation menu" }));
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });
});
