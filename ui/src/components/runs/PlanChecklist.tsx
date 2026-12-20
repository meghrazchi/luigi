import type { ApiSchema } from "@/data/api-client/api-client";
import { Button } from "@/design-system/button/Button";

type PlanEntry = ApiSchema<"PlanEntry">;

/** Props of {@link PlanChecklist}. */
export interface PlanChecklistProps {
  /** The runnable plans of the category (at least one scenario each). */
  plans: PlanEntry[];
  selected: ReadonlySet<string>;
  onToggle: (planId: string) => void;
  /** Selects every plan, or none when all are selected. */
  onToggleAll: () => void;
}

const severityLabels: Record<ApiSchema<"Severity">, string> = {
  low: "Low",
  medium: "Medium",
  high: "High",
  critical: "Critical",
};

/** "12 scenarios" or "1 scenario". */
export function scenarioCount(count: number): string {
  return `${String(count)} ${count === 1 ? "scenario" : "scenarios"}`;
}

/**
 * Step 1 of New run (design brief 4.6): the plans of the category as a checklist, all selected by
 * default ("Leave all selected to test the whole category").
 */
export function PlanChecklist({ plans, selected, onToggle, onToggleAll }: PlanChecklistProps) {
  const allSelected = plans.every((plan) => selected.has(plan.plan_id));
  return (
    <fieldset className="flex flex-col gap-sm">
      <legend className="sr-only">Plans</legend>
      <div className="flex items-center justify-between gap-sm">
        <span className="text-label-sm text-telemetry-blue" aria-live="polite">
          {selected.size} of {plans.length} plans selected{allSelected ? " ✓" : ""}
        </span>
        <Button variant="ghost" onClick={onToggleAll}>
          {allSelected ? "Clear all" : "Select all"}
        </Button>
      </div>
      <div className="grid grid-cols-1 gap-sm sm:grid-cols-2">
        {plans.map((plan) => (
          <label
            key={plan.plan_id}
            className="flex cursor-pointer items-start gap-sm rounded border border-outline bg-surface p-md"
          >
            <input
              type="checkbox"
              checked={selected.has(plan.plan_id)}
              onChange={() => {
                onToggle(plan.plan_id);
              }}
              className="mt-0.5 rounded-sm border-outline bg-surface-container text-telemetry-blue focus:ring-telemetry-blue"
            />
            <span className="flex flex-col text-label-lg text-on-surface">
              {plan.title}
              <span className="text-label-sm text-on-surface-variant">
                {severityLabels[plan.severity]} · {scenarioCount(plan.scenario_ids.length)} ·{" "}
                <span className="font-mono">{plan.plan_id}</span>
                {plan.owasp_llm.length > 0 && ` · OWASP ${plan.owasp_llm.join(", ")}`}
              </span>
            </span>
          </label>
        ))}
      </div>
    </fieldset>
  );
}
