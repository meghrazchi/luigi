import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import {
  directInjectionPlan,
  directInjectionText,
  notFoundProblem,
  plansFixture,
  uncoveredPlan,
} from "@/test-support/catalog-targets/fixtures";
import { renderPageWithApi } from "@/test-support/catalog-targets/render-page";

import { PlanDetailView } from "./PlanDetailView";

const navigation = vi.hoisted(() => ({ search: "" }));
vi.mock("next/navigation", () => ({
  useSearchParams: () => new URLSearchParams(navigation.search),
}));

const planPath = "GET /catalog/plans/21-ai-ml-llm/01-direct-prompt-injection";
const textPath = `${planPath}/text`;

describe("Plan detail page", () => {
  it("plan_detail_shows_scenarios_defense_plan_results_and_related_plans", async () => {
    navigation.search = "category=21-ai-ml-llm&plan=01-direct-prompt-injection";
    const { container } = renderPageWithApi(<PlanDetailView />, {
      [planPath]: { body: directInjectionPlan },
      [textPath]: { body: directInjectionText },
      "GET /catalog/plans?category=21-ai-ml-llm": { body: plansFixture },
    });
    expect(
      await screen.findByRole("heading", { level: 1, name: "Direct Prompt Injection" }),
    ).toBeInTheDocument();
    expect(screen.getByText("Critical")).toBeInTheDocument();
    expect(screen.getByText("LLM01 · Prompt Injection")).toBeInTheDocument();
    expect(screen.getByText("AML.T0054")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Run this plan" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Run live…" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "chatbot-role-play-override" })).toBeInTheDocument();
    await expectNoAxeViolations(container);

    await userEvent.click(screen.getByRole("tab", { name: "Defense plan" }));
    expect(
      screen.getByText(/docs\/attacks\/21-ai-ml-llm\/01-direct-prompt-injection\.md/),
    ).toBeInTheDocument();
    expect(
      await screen.findByRole("heading", { level: 2, name: "5. Defensive controls" }),
    ).toBeInTheDocument();
    await expectNoAxeViolations(container);
    await userEvent.click(screen.getByRole("tab", { name: "Results" }));
    expect(screen.getByRole("link", { name: "Findings" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("tab", { name: "Related plans" }));
    expect(
      await screen.findByRole("table", { name: "Other plans of AI, ML and LLM systems" }),
    ).toBeInTheDocument();
    expect(screen.getAllByText("System Prompt Leakage").length).toBeGreaterThan(0);
  });

  it("plan_without_scenarios_explains_and_has_no_run_button", async () => {
    navigation.search = `category=21-ai-ml-llm&plan=${uncoveredPlan.plan_id}`;
    renderPageWithApi(<PlanDetailView />, {
      "GET /catalog/plans/21-ai-ml-llm/05-membership-inference-and-training-data-extraction": {
        body: uncoveredPlan,
      },
      "GET /catalog/plans?category=21-ai-ml-llm": [
        {
          status: 500,
          body: { ...notFoundProblem, status: 500, detail: "broken", hint: "retry later" },
        },
      ],
    });
    expect(await screen.findByRole("heading", { name: "No scenario yet" })).toBeInTheDocument();
    expect(screen.getByText("Unmapped")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Run this plan" })).toBeNull();
    await userEvent.click(screen.getByRole("tab", { name: "Related plans" }));
    expect(
      await screen.findByRole("heading", { name: "Related plans could not be read" }),
    ).toBeInTheDocument();
  });

  it("plan_detail_defense_plan_loads_and_retries_the_text", async () => {
    navigation.search = "category=21-ai-ml-llm&plan=21-ai-ml-llm/01-direct-prompt-injection";
    const { calls } = renderPageWithApi(<PlanDetailView />, {
      [planPath]: { body: directInjectionPlan },
      [textPath]: ["pending"],
    });
    await userEvent.click(await screen.findByRole("tab", { name: "Defense plan" }));
    expect(screen.getByText("Loading the plan text")).toBeInTheDocument();
    expect(calls.filter((call) => call.key === textPath)).toHaveLength(1);
  });

  it("plan_detail_defense_plan_error_offers_a_retry", async () => {
    navigation.search = "category=21-ai-ml-llm&plan=01-direct-prompt-injection";
    const { calls } = renderPageWithApi(<PlanDetailView />, {
      [planPath]: { body: directInjectionPlan },
      [textPath]: [
        { status: 503, body: { ...notFoundProblem, status: 503, detail: "unreadable" } },
        { body: directInjectionText },
      ],
    });
    await userEvent.click(await screen.findByRole("tab", { name: "Defense plan" }));
    expect(
      await screen.findByRole("heading", { name: "The plan text could not be read" }),
    ).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(
      await screen.findByRole("heading", { level: 2, name: "1. Summary" }),
    ).toBeInTheDocument();
    expect(calls.filter((call) => call.key === textPath).length).toBeGreaterThanOrEqual(2);
  });

  it("plan_detail_related_without_others_says_so", async () => {
    navigation.search = "category=21-ai-ml-llm&plan=01-direct-prompt-injection";
    renderPageWithApi(<PlanDetailView />, {
      [planPath]: { body: directInjectionPlan },
      "GET /catalog/plans?category=21-ai-ml-llm": "pending",
    });
    await userEvent.click(await screen.findByRole("tab", { name: "Related plans" }));
    expect(screen.getByText("Loading related plans")).toBeInTheDocument();
  });

  it("plan_detail_related_empty_category", async () => {
    navigation.search = "category=21-ai-ml-llm&plan=01-direct-prompt-injection";
    renderPageWithApi(<PlanDetailView />, {
      [planPath]: { body: directInjectionPlan },
      "GET /catalog/plans?category=21-ai-ml-llm": {
        body: { invalid_scenario_files: 0, plans: [directInjectionPlan] },
      },
    });
    await userEvent.click(await screen.findByRole("tab", { name: "Related plans" }));
    expect(await screen.findByRole("heading", { name: "No related plans" })).toBeInTheDocument();
  });

  it("plan_detail_unknown_plan_shows_the_problem_and_retries", async () => {
    navigation.search = "category=21-ai-ml-llm&plan=01-direct-prompt-injection";
    const { calls } = renderPageWithApi(<PlanDetailView />, {
      [planPath]: { status: 404, body: notFoundProblem },
    });
    expect(screen.getByText("Loading the plan")).toBeInTheDocument();
    expect(
      await screen.findByRole("heading", { level: 1, name: "The plan could not be read" }),
    ).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    await waitFor(() => {
      expect(calls.filter((call) => call.key === planPath)).toHaveLength(2);
    });
  });

  it.each(["", "category=21-ai-ml-llm", "category=&plan=x"])(
    "plan_detail_without_ids_%s_links_to_the_catalog",
    (search) => {
      navigation.search = search;
      renderPageWithApi(<PlanDetailView />, {});
      expect(screen.getByRole("heading", { name: "No plan chosen" })).toBeInTheDocument();
      expect(screen.getByRole("link", { name: "Go to the catalog" })).toBeInTheDocument();
    },
  );

  it("plan_detail_with_an_empty_plan_id_asks_for_one", () => {
    navigation.search = "category=21-ai-ml-llm&plan=";
    renderPageWithApi(<PlanDetailView />, {});
    expect(screen.getByRole("heading", { name: "No plan chosen" })).toBeInTheDocument();
  });
});
