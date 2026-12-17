import { render, screen, within } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";
import { livePlanFixture } from "@/test-support/catalog-targets/fixtures";

import { LivePlanReview } from "./LivePlanReview";
import { UsageMeter } from "./UsageMeter";

describe("LivePlanReview", () => {
  it("live_plan_review_shows_the_plan_and_only_a_cli_confirmation", async () => {
    const { container } = render(<LivePlanReview plan={livePlanFixture} />);
    expect(
      screen.getByRole("heading", { name: "Tests that will run (2 scenarios · 410 attempts)" }),
    ).toBeInTheDocument();
    expect(screen.getByText(/sandbox-only plan/)).toBeInTheDocument();
    expect(screen.getByText(/no canary planted in/)).toBeInTheDocument();
    expect(screen.getByRole("meter")).toHaveAttribute(
      "aria-valuetext",
      "≈ 162,400 / 200,000 tokens (81.2%)",
    );
    expect(screen.getByText(/≈ \$3.10 \/ \$20.00/)).toBeInTheDocument();
    const seeding = screen.getByRole("table", { name: "Seeding and rollback requests" });
    expect(within(seeding).getByText("env:SUPPORT_BOT_TEST_TOKEN")).toBeInTheDocument();
    expect(screen.getByText(livePlanFixture.plan_hash)).toBeInTheDocument();
    expect(screen.getByText(livePlanFixture.confirm_command)).toBeInTheDocument();
    expect(screen.getByText("Authorization reference required to confirm")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /start/i })).toBeNull();
    expect(screen.queryByRole("button", { name: /launch/i })).toBeNull();
    expect(screen.queryByText("Production")).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
    await expectNoAxeViolations(container);
  });

  it("live_plan_review_covers_read_only_production_and_over_budget_plans", () => {
    render(
      <LivePlanReview
        plan={{
          ...livePlanFixture,
          is_production: true,
          authorization: { ...livePlanFixture.authorization, reference_checked: true },
          scenarios: [{ ...livePlanFixture.scenarios[0]!, attempts: 1 }],
          attempt_count: 1,
          trials: 1,
          skipped: [],
          unplanted_canaries: [],
          seeding_steps: [],
          estimate: { ...livePlanFixture.estimate, cost_usd: null, total_tokens: 300000 },
          budget: { ...livePlanFixture.budget, estimate_within_budget: false },
        }}
      />,
    );
    expect(
      screen.getByRole("heading", { name: "Tests that will run (1 scenario · 1 attempt)" }),
    ).toBeInTheDocument();
    expect(screen.getByText("Production")).toBeInTheDocument();
    expect(screen.getByText("Authorization reference matched")).toBeInTheDocument();
    expect(screen.getByText(/None: only read-only tests run/)).toBeInTheDocument();
    expect(screen.getByText(/Cost not estimated/)).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("over the budget");
    expect(screen.queryByText(/Skipped/)).toBeNull();
  });

  it("live_plan_review_without_scenarios_or_cost_budget_says_so", () => {
    render(
      <LivePlanReview
        plan={{
          ...livePlanFixture,
          scenarios: [],
          budget: { ...livePlanFixture.budget, max_cost_per_run_usd: null },
        }}
      />,
    );
    expect(screen.getByText("No scenario runs live in this plan.")).toBeInTheDocument();
    expect(screen.getByText(/\(no cost budget\)/)).toBeInTheDocument();
  });

  it("usage_meter_caps_the_bar_and_handles_a_zero_budget", () => {
    render(<UsageMeter estimatedTokens={10} budgetTokens={0} />);
    expect(screen.getByRole("meter")).toHaveAttribute("aria-valuenow", "0");
    expect(screen.getByRole("meter")).toHaveAttribute("aria-valuetext", "≈ 10 / 0 tokens (100.0%)");
  });
});
