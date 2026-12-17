import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import { planEntry, plannedRun, planList } from "@/test-support/runs-fixtures";

import { PlanChecklist, scenarioCount } from "./PlanChecklist";
import { PlanSummaryCard } from "./PlanSummaryCard";

const plans = planList.plans.slice(0, 3);

describe("PlanChecklist and PlanSummaryCard", () => {
  it("names_the_owasp_codes_of_mapped_plans_only", () => {
    const mapped = planEntry("01-direct-prompt-injection", "Direct prompt injection");
    const unmapped = {
      ...planEntry("98-unmapped", "Unmapped plan"),
      owasp_llm: [],
      standards_mapping: "unmapped" as const,
    };
    render(
      <PlanChecklist
        plans={[mapped, unmapped]}
        selected={new Set()}
        onToggle={vi.fn()}
        onToggleAll={vi.fn()}
      />,
    );
    expect(
      screen.getByRole("checkbox", { name: /Direct prompt injection.*OWASP LLM01/ }),
    ).toBeInTheDocument();
    expect(screen.getByRole("checkbox", { name: /Unmapped plan/ })).not.toHaveAccessibleName(
      /OWASP/,
    );
  });

  it("toggles_plans_and_all_of_them", async () => {
    const onToggle = vi.fn();
    const onToggleAll = vi.fn();
    const { container, rerender } = render(
      <PlanChecklist
        plans={plans}
        selected={new Set(plans.map((plan) => plan.plan_id))}
        onToggle={onToggle}
        onToggleAll={onToggleAll}
      />,
    );
    expect(screen.getByText("3 of 3 plans selected ✓")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("checkbox", { name: /System prompt leakage/ }));
    expect(onToggle).toHaveBeenCalledWith("21-ai-ml-llm/14-system-prompt-leakage");
    await userEvent.click(screen.getByRole("button", { name: "Clear all" }));
    expect(onToggleAll).toHaveBeenCalledTimes(1);
    await expectNoAxeViolations(container);
    rerender(
      <PlanChecklist
        plans={plans}
        selected={new Set()}
        onToggle={onToggle}
        onToggleAll={onToggleAll}
      />,
    );
    expect(screen.getByRole("button", { name: "Select all" })).toBeInTheDocument();
    expect(scenarioCount(1)).toBe("1 scenario");
  });

  it("summary_shows_the_dry_run_a_notice_or_a_skeleton", async () => {
    const onStart = vi.fn();
    const { container, rerender } = render(<PlanSummaryCard plan={plannedRun} onStart={onStart} />);
    expect(screen.getByText("1,440")).toBeInTheDocument();
    expect(screen.getByText("blake3:3f9a1c0b7e21…")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Start sandbox run" }));
    expect(onStart).toHaveBeenCalledTimes(1);
    await expectNoAxeViolations(container);
    rerender(
      <PlanSummaryCard
        plan={undefined}
        notice={<p>Fix the fields</p>}
        onStart={onStart}
        startDisabledReason="Starts once the dry run is ready."
      />,
    );
    expect(screen.getByText("Fix the fields")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Start sandbox run" })).toBeDisabled();
    rerender(<PlanSummaryCard plan={undefined} onStart={onStart} starting />);
    expect(screen.queryByText("Fix the fields")).toBeNull();
  });
});
