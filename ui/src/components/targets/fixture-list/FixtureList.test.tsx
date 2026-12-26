import { render, screen, within } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";

import { FixtureList, fixtureApps } from "./FixtureList";

describe("FixtureList", () => {
  it("fixture_list_shows_the_ten_fixture_apps_without_a_status", async () => {
    const { container } = render(<FixtureList />);
    const items = within(screen.getByRole("list", { name: "Built-in test apps" })).getAllByRole(
      "listitem",
    );
    expect(items).toHaveLength(fixtureApps.length);
    expect(screen.getByText("fixture-rate-limited")).toBeInTheDocument();
    expect(screen.getByText("fixture-peer-agent")).toBeInTheDocument();
    expect(screen.getByText("fixture-model-registry")).toBeInTheDocument();
    expect(screen.getByText("rate-limit, token-limit")).toBeInTheDocument();
    expect(screen.queryByText("Ready")).toBeNull();
    await expectNoAxeViolations(container);
  });
});
