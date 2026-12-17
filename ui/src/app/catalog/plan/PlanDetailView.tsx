"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ButtonLink } from "@/components/button-link/ButtonLink";
import {
  fullPlanId,
  newRunHref,
  planSlug,
  scenarioHref,
} from "@/components/catalog/catalog-routes";
import { PlanList, type PlanEntry } from "@/components/catalog/plan-list/PlanList";
import { PlanText } from "@/components/catalog/plan-text/PlanText";
import { SeverityChip } from "@/components/catalog/severity-chip/SeverityChip";
import { StandardsCodes } from "@/components/catalog/standards-codes/StandardsCodes";
import { PageHeader } from "@/components/page-header/PageHeader";
import { useApiQuery } from "@/data/api-session/use-api-query";
import { Panel } from "@/design-system/panel/Panel";
import { Skeleton } from "@/design-system/skeleton/Skeleton";
import { EmptyState, ErrorState } from "@/design-system/state-block/StateBlock";
import { Tabs } from "@/design-system/tabs/Tabs";

import { ProblemState } from "../../_catalog-targets/ProblemState";

const linkClassName = "text-telemetry-blue hover:underline";

function ScenariosTab({ plan }: { plan: PlanEntry }) {
  if (plan.scenario_ids.length === 0) {
    return (
      <EmptyState
        icon="description"
        title="No scenario yet"
        description="Luigi has no scenario for this plan yet. The defense plan is still useful."
      />
    );
  }
  return (
    <Panel title="Scenarios" description="Each scenario verifies this plan's controls.">
      <ul aria-label="Scenarios of this plan" className="flex flex-col gap-sm">
        {plan.scenario_ids.map((scenario) => (
          <li
            key={scenario}
            className="flex flex-wrap items-center justify-between gap-sm rounded border border-outline bg-surface p-md"
          >
            <Link
              href={scenarioHref(scenario)}
              className={`font-mono text-mono-md ${linkClassName}`}
            >
              {scenario}
            </Link>
          </li>
        ))}
      </ul>
    </Panel>
  );
}

function DefensePlanTab({ plan }: { plan: PlanEntry }) {
  const text = useApiQuery("/catalog/plans/{category}/{plan}/text", {
    path: { category: plan.category, plan: planSlug(plan.category, plan.plan_id) },
  });
  return (
    <Panel
      title="Defense plan"
      description={`The knowledge base plan docs/attacks/${fullPlanId(plan.category, plan.plan_id)}.md, as plain text.`}
    >
      {text.isError && (
        <ProblemState
          title="The plan text could not be read"
          error={text.error}
          onRetry={() => void text.refetch()}
        />
      )}
      {text.isPending && <Skeleton label="Loading the plan text" className="h-96 w-full" />}
      {text.data !== undefined && <PlanText view={text.data} />}
      <p className="text-label-sm text-on-surface-variant">
        Content hash recorded by runs:{" "}
        <span className="break-all font-mono text-mono-sm">{plan.content_hash}</span>
      </p>
    </Panel>
  );
}

function ResultsTab() {
  return (
    <Panel title="Results" border="dashed">
      <p className="text-body-md text-on-surface-variant">
        Per-plan results are not available here yet. See attack success rates with their ranges on
        the{" "}
        <Link href="/stats/" className={linkClassName}>
          Results
        </Link>{" "}
        page and open findings on the{" "}
        <Link href="/findings/" className={linkClassName}>
          Findings
        </Link>{" "}
        page.
      </p>
    </Panel>
  );
}

function RelatedTab({ plan }: { plan: PlanEntry }) {
  const related = useApiQuery("/catalog/plans", { query: { category: plan.category } });
  if (related.isError) {
    return <ProblemState title="Related plans could not be read" error={related.error} />;
  }
  if (related.data === undefined) {
    return <Skeleton label="Loading related plans" className="h-48 w-full" />;
  }
  return (
    <PlanList
      caption={`Other plans of ${plan.category_name}`}
      plans={related.data.plans.filter((other) => other.plan_id !== plan.plan_id)}
      emptyState={
        <EmptyState title="No related plans" description="This category has no other plan." />
      }
    />
  );
}

function PlanDetail({ category, planId }: { category: string; planId: string }) {
  const query = useApiQuery("/catalog/plans/{category}/{plan}", {
    path: { category, plan: planId },
  });
  if (query.isError) {
    return (
      <ProblemState
        placement="page"
        title="The plan could not be read"
        error={query.error}
        onRetry={() => void query.refetch()}
      />
    );
  }
  if (query.data === undefined) {
    return <Skeleton label="Loading the plan" className="h-64 w-full" />;
  }
  const plan = query.data;
  const runnable = plan.scenario_ids.length > 0;
  return (
    <>
      <div className="flex flex-wrap items-center gap-sm">
        <SeverityChip severity={plan.severity} />
        <span className="font-mono text-mono-sm text-on-surface-variant">
          {fullPlanId(plan.category, plan.plan_id)}
        </span>
        <span className="text-label-sm text-on-surface-variant">· {plan.category_name}</span>
      </div>
      <div className="flex flex-wrap items-center gap-sm">
        <span className="text-label-sm text-on-surface-variant">OWASP LLM · ATLAS:</span>
        <StandardsCodes plan={plan} variant="full" />
      </div>
      <PageHeader
        title={plan.title}
        job="What is this attack, how do we defend, and how did our defenses do?"
        actions={
          <>
            {runnable && (
              <ButtonLink href="/targets/" icon="sensors">
                Run live…
              </ButtonLink>
            )}
            {runnable && (
              <ButtonLink href={newRunHref(plan.category, plan.plan_id)} variant="primary">
                Run this plan
              </ButtonLink>
            )}
          </>
        }
      />
      <Tabs
        label="Plan sections"
        items={[
          {
            value: "scenarios",
            label: `Scenarios (${plan.scenario_ids.length})`,
            content: <ScenariosTab plan={plan} />,
          },
          { value: "defense", label: "Defense plan", content: <DefensePlanTab plan={plan} /> },
          { value: "results", label: "Results", content: <ResultsTab /> },
          { value: "related", label: "Related plans", content: <RelatedTab plan={plan} /> },
        ]}
      />
    </>
  );
}

/** One plan of the catalog, chosen by `?category=` and `?plan=`. */
export function PlanDetailView() {
  const searchParams = useSearchParams();
  const category = searchParams.get("category");
  const planId = searchParams.get("plan");
  if (category === null || planId === null || category === "" || planId === "") {
    return (
      <>
        <ErrorState
          placement="page"
          title="No plan chosen"
          reason="This address does not name a category and a plan."
          fix="Open a plan from the catalog."
        />
        <Link href="/catalog/" className={`self-center text-label-lg ${linkClassName}`}>
          Go to the catalog
        </Link>
      </>
    );
  }
  return <PlanDetail category={category} planId={planSlug(category, planId)} />;
}
