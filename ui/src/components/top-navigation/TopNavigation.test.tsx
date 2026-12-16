import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import { renderWithProviders } from "@/test-support/render";

import { TopNavigation, type TopNavigationProps } from "./TopNavigation";

function renderTopNavigation(overrides: Partial<TopNavigationProps> = {}) {
  const props: TopNavigationProps = {
    currentSection: "runs",
    modeLabel: "Sandbox · Local",
    user: { displayName: "Local user", roles: ["all roles"], timeZone: "UTC" },
    onOpenSearch: vi.fn(),
    onOpenNavigation: vi.fn(),
    ...overrides,
  };
  return { props, ...renderWithProviders(<TopNavigation {...props} />) };
}

describe("TopNavigation", () => {
  it("top_navigation_lists_the_seven_sections_and_marks_the_current_one", async () => {
    const { container } = renderTopNavigation();
    const navigation = screen.getByRole("navigation", { name: "Primary navigation" });
    const links = within(navigation).getAllByRole("link");
    expect(links.map((link) => link.textContent)).toStrictEqual([
      "Overview",
      "Runs",
      "Results",
      "Findings",
      "Catalog",
      "Targets",
      "Reports",
    ]);
    expect(within(navigation).getByRole("link", { name: "Runs" })).toHaveAttribute(
      "aria-current",
      "page",
    );
    expect(within(navigation).getByRole("link", { name: "Overview" })).not.toHaveAttribute(
      "aria-current",
    );
    expect(screen.getByText("Sandbox · Local")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Help and glossary" })).toHaveAttribute(
      "href",
      expect.stringMatching(/^\/help\/?$/),
    );
    expect(screen.getByRole("link", { name: /go to Overview/ })).toHaveAttribute("href", "/");
    await expectNoAxeViolations(container);
  });

  it("top_navigation_buttons_open_search_and_the_drawer", async () => {
    const { props } = renderTopNavigation({ currentSection: undefined });
    await userEvent.click(screen.getByRole("button", { name: "Search (Ctrl+K)" }));
    await userEvent.click(screen.getByRole("button", { name: "Open navigation menu" }));
    expect(props.onOpenSearch).toHaveBeenCalledOnce();
    expect(props.onOpenNavigation).toHaveBeenCalledOnce();
    expect(screen.queryByRole("link", { current: "page" })).toBeNull();
  });

  it("top_navigation_live_shows_the_live_chip_instead_of_the_mode", () => {
    renderTopNavigation({ live: true });
    expect(screen.getByText("LIVE")).toBeInTheDocument();
    expect(screen.queryByText("Sandbox · Local")).toBeNull();
  });
});
