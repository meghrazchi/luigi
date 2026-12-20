import Link from "next/link";
import type { ReactNode } from "react";

import type { ApiSchema } from "@/data/api-client/api-client";
import { DataTable, type DataTableColumn } from "@/design-system/data-table/DataTable";

import { fullPlanId, newRunHref, planHref } from "../catalog-routes";
import { SeverityChip, severityRank } from "../severity-chip/SeverityChip";
import { StandardsCodes } from "../standards-codes/StandardsCodes";

/** One plan of the catalog API. */
export type PlanEntry = ApiSchema<"PlanEntry">;

/** Props of {@link PlanList}. */
export interface PlanListProps {
  plans: PlanEntry[];
  /** Accessible name of the table, such as "Plans of AI, ML and LLM systems". */
  caption: string;
  /** Shown when no plan matches. */
  emptyState: ReactNode;
}

const linkClassName = "text-label-sm text-telemetry-blue hover:underline";

function ScenarioCount({ plan }: { plan: PlanEntry }) {
  const count = plan.scenario_ids.length;
  if (count === 0) {
    return <span className="text-on-surface-variant">Not runnable yet</span>;
  }
  return <span>{count === 1 ? "1 scenario" : `${count} scenarios`}</span>;
}

function RunLink({ plan }: { plan: PlanEntry }) {
  if (plan.scenario_ids.length === 0) {
    return null;
  }
  return (
    <Link
      href={newRunHref(plan.category, plan.plan_id)}
      className={linkClassName}
      aria-label={`Run ${plan.title} in the sandbox`}
    >
      Run →
    </Link>
  );
}

function PlanTitle({ plan }: { plan: PlanEntry }) {
  return (
    <div>
      <Link
        href={planHref(plan.category, plan.plan_id)}
        className="text-on-surface hover:underline"
      >
        {plan.title}
      </Link>
      <div className="font-mono text-mono-sm text-on-surface-variant">
        {fullPlanId(plan.category, plan.plan_id)}
      </div>
    </div>
  );
}

const columns: DataTableColumn<PlanEntry>[] = [
  {
    id: "plan",
    header: "Plan",
    cell: (plan) => <PlanTitle plan={plan} />,
    sortValue: (plan) => plan.plan_id,
  },
  {
    id: "severity",
    header: "Severity",
    cell: (plan) => <SeverityChip severity={plan.severity} />,
    sortValue: (plan) => severityRank(plan.severity),
  },
  {
    id: "standards",
    header: "OWASP LLM · ATLAS",
    cell: (plan) => <StandardsCodes plan={plan} />,
    sortValue: (plan) => plan.owasp_llm[0] ?? "~",
  },
  {
    id: "scenarios",
    header: "Scenarios",
    cell: (plan) => <ScenarioCount plan={plan} />,
    sortValue: (plan) => plan.scenario_ids.length,
  },
  {
    id: "action",
    header: "Action",
    align: "end",
    cell: (plan) => <RunLink plan={plan} />,
  },
];

/**
 * The plans of the catalog (design `luigi_catalog_targets`): a sortable table from `md` up, and
 * one card per plan on small screens (`luigi_catalog_targets_mobile`), each with its OWASP LLM and
 * ATLAS codes or "Unmapped" (ADR-0066 c). Runnable plans link to a
 * prefilled sandbox New run; plans without scenarios say "Not runnable yet" as a fact.
 */
export function PlanList({ plans, caption, emptyState }: PlanListProps) {
  if (plans.length === 0) {
    return <>{emptyState}</>;
  }
  return (
    <>
      <div className="hidden md:block">
        <DataTable
          caption={caption}
          columns={columns}
          rows={plans}
          getRowId={(plan) => `${plan.category}/${plan.plan_id}`}
        />
      </div>
      <ul aria-label={caption} className="flex flex-col gap-sm md:hidden">
        {plans.map((plan) => (
          <li
            key={`${plan.category}/${plan.plan_id}`}
            className="flex flex-col gap-xs rounded-lg border border-outline bg-surface-container p-lg"
          >
            <div className="flex items-center justify-between gap-sm">
              <span className="font-mono text-mono-sm text-on-surface-variant">
                {fullPlanId(plan.category, plan.plan_id)}
              </span>
              <SeverityChip severity={plan.severity} />
            </div>
            <Link
              href={planHref(plan.category, plan.plan_id)}
              className="text-label-lg text-on-surface hover:underline"
            >
              {plan.title}
            </Link>
            <StandardsCodes plan={plan} />
            <div className="flex items-center justify-between gap-sm text-label-sm text-on-surface-variant">
              <ScenarioCount plan={plan} />
              <RunLink plan={plan} />
            </div>
          </li>
        ))}
      </ul>
    </>
  );
}
