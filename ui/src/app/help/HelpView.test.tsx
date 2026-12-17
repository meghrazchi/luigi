import { screen } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";
import {
  createFakeApi,
  problemResponse,
  renderWithApi,
  versionFixture,
} from "@/test-support/settings-area-api";

import { HelpView } from "./HelpView";

// The lazily loaded modules are imported up front, so a test waits on its data, never on module
// loading, whose time depends on the machine's load.
import "@/components/help/Glossary";

describe("Help page", () => {
  it("help_shows_guide_glossary_shortcuts_and_version", async () => {
    const { container } = renderWithApi(
      <HelpView />,
      createFakeApi({ "/version": versionFixture }),
    );
    expect(
      screen.getByRole("heading", { level: 1, name: "Help and glossary" }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { level: 2, name: "What the numbers mean" }),
    ).toBeInTheDocument();
    expect(await screen.findByLabelText("Search the glossary")).toBeInTheDocument();
    expect(screen.getByText("Ctrl+K / Cmd+K")).toBeInTheDocument();
    expect(await screen.findByText("Luigi 0.7.0 · API v1")).toBeInTheDocument();
    await expectNoAxeViolations(container);
  });

  it("help_shows_loading_while_the_version_comes", () => {
    renderWithApi(
      <HelpView />,
      createFakeApi({ "/version": () => new Promise<Response>(() => undefined) }),
    );
    expect(screen.getByText("Loading…")).toBeInTheDocument();
  });

  it("help_without_a_version_says_so", async () => {
    renderWithApi(<HelpView />, createFakeApi({ "/version": () => problemResponse(500, "no") }));
    expect(await screen.findByText(/Not available/)).toBeInTheDocument();
  });
});
