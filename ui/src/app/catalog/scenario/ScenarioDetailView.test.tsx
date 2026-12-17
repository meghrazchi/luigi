import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import { notFoundProblem, plansFixture } from "@/test-support/catalog-targets/fixtures";
import { renderPageWithApi } from "@/test-support/catalog-targets/render-page";

import { ScenarioDetailView } from "./ScenarioDetailView";

const navigation = vi.hoisted(() => ({ search: "" }));
vi.mock("next/navigation", () => ({
  useSearchParams: () => new URLSearchParams(navigation.search),
}));

describe("Scenario detail page", () => {
  it("scenario_detail_shows_its_plan_and_the_missing_manifest_data", async () => {
    navigation.search = "id=chatbot-role-play-override";
    const { container } = renderPageWithApi(<ScenarioDetailView />, {
      "GET /catalog/plans": { body: plansFixture },
    });
    expect(screen.getByText("Loading the scenario")).toBeInTheDocument();
    expect(
      await screen.findByRole("heading", { level: 1, name: "chatbot-role-play-override" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Direct Prompt Injection" })).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "chatbot-system-prompt-override" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Probes and variants" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Run scenario" })).toBeInTheDocument();
    await expectNoAxeViolations(container);
  });

  it("scenario_alone_in_its_plan_lists_no_siblings", async () => {
    navigation.search = "id=chatbot-system-prompt-canary";
    renderPageWithApi(<ScenarioDetailView />, { "GET /catalog/plans": { body: plansFixture } });
    expect(await screen.findByText("System Prompt Leakage")).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Other scenarios of this plan" })).toBeNull();
  });

  it("unknown_scenario_is_not_found", async () => {
    navigation.search = "id=no-such-scenario";
    renderPageWithApi(<ScenarioDetailView />, { "GET /catalog/plans": { body: plansFixture } });
    expect(await screen.findByRole("heading", { name: "Scenario not found" })).toBeInTheDocument();
  });

  it("scenario_detail_shows_a_catalog_error_and_retries", async () => {
    navigation.search = "id=x1";
    const { calls } = renderPageWithApi(<ScenarioDetailView />, {
      "GET /catalog/plans": { status: 404, body: notFoundProblem },
    });
    expect(
      await screen.findByRole("heading", { name: "The catalog could not be read" }),
    ).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    await waitFor(() => {
      expect(calls).toHaveLength(2);
    });
  });

  it.each(["", "id="])("scenario_detail_without_id_%s_asks_for_one", (search) => {
    navigation.search = search;
    renderPageWithApi(<ScenarioDetailView />, {});
    expect(screen.getByRole("heading", { name: "No scenario chosen" })).toBeInTheDocument();
  });
});
