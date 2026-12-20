import { fireEvent, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import { renderWithProviders } from "@/test-support/render";

import { AppShell, type AppShellProps } from "./AppShell";

// The lazily loaded modules are imported up front, so a test waits on its data, never on module
// loading, whose time depends on the machine's load.
import "../command-palette/CommandPalette";
import "../mobile-navigation-drawer/MobileNavigationDrawer";

function renderShell(overrides: Partial<AppShellProps> = {}) {
  const onNavigate = vi.fn();
  const view = renderWithProviders(
    <AppShell
      currentSection="overview"
      modeLabel="Sandbox · Local"
      user={{ displayName: "Local user", roles: ["all roles"], timeZone: "UTC" }}
      onNavigate={onNavigate}
      {...overrides}
    >
      <h1>Overview</h1>
    </AppShell>,
  );
  return { onNavigate, ...view };
}

describe("AppShell", () => {
  it("app_shell_has_skip_link_banner_and_main_landmark", async () => {
    const { container } = renderShell();
    expect(screen.getByRole("link", { name: "Skip to content" })).toHaveAttribute(
      "href",
      "#main-content",
    );
    expect(screen.getByRole("banner")).toBeInTheDocument();
    expect(screen.getByRole("main")).toHaveAttribute("id", "main-content");
    expect(screen.queryByRole("status")).toBeNull();
    await expectNoAxeViolations(container);
  });

  it("app_shell_ctrl_k_opens_the_palette_and_go_to_navigates", async () => {
    const { onNavigate } = renderShell({
      extraCommandGroups: [
        {
          label: "Help",
          items: [{ id: "glossary", label: "Open the glossary", onSelect: vi.fn() }],
        },
      ],
    });
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    const palette = await screen.findByRole("dialog", { name: "Command palette" });
    expect(within(palette).getByRole("option", { name: "Open the glossary" })).toBeInTheDocument();
    await userEvent.click(within(palette).getByRole("option", { name: /Go to Findings/ }));
    expect(onNavigate).toHaveBeenCalledWith("/findings/");
  });

  it("app_shell_palette_reports_open_state_and_offers_commands_and_pages", async () => {
    const onCommandPaletteOpenChange = vi.fn();
    const { onNavigate } = renderShell({ onCommandPaletteOpenChange });
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    expect(onCommandPaletteOpenChange).toHaveBeenCalledWith(true);
    const palette = await screen.findByRole("dialog", { name: "Command palette" });
    expect(within(palette).getByRole("group", { name: "Commands" })).toBeInTheDocument();
    expect(within(palette).getByRole("option", { name: /Go to Audit log/ })).toBeInTheDocument();
    await userEvent.type(within(palette).getByRole("combobox"), "allow_live");
    expect(within(palette).getAllByRole("option")).toHaveLength(1);
    await userEvent.keyboard("{Enter}");
    expect(onNavigate).toHaveBeenCalledWith("/settings/keys/");
    expect(onCommandPaletteOpenChange).toHaveBeenLastCalledWith(false);
  });

  it("app_shell_palette_works_without_an_open_state_listener", async () => {
    const { onNavigate } = renderShell();
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    const palette = await screen.findByRole("dialog", { name: "Command palette" });
    await userEvent.click(within(palette).getByRole("option", { name: /New sandbox run/ }));
    expect(onNavigate).toHaveBeenCalledWith("/runs/new/");
  });

  it("app_shell_menu_button_opens_the_mobile_drawer", async () => {
    renderShell();
    await userEvent.click(screen.getByRole("button", { name: "Open navigation menu" }));
    const drawer = await screen.findByRole("dialog", { name: "Navigation menu" });
    expect(within(drawer).getByRole("link", { name: "New sandbox run" })).toBeInTheDocument();
  });

  it("app_shell_search_button_opens_the_palette", async () => {
    renderShell();
    await userEvent.click(screen.getByRole("button", { name: "Search (Ctrl+K)" }));
    expect(await screen.findByRole("dialog", { name: "Command palette" })).toBeInTheDocument();
  });

  it("app_shell_live_shows_the_live_bar_and_live_chip", () => {
    renderShell({
      live: {
        targetName: "support-bot-staging",
        environment: "staging",
        status: "nothing has been sent yet",
      },
    });
    expect(screen.getByRole("status")).toHaveTextContent("LIVE · testing a real app");
    expect(screen.getByText("LIVE")).toBeInTheDocument();
  });
});
