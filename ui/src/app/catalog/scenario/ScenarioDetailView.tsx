"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ButtonLink } from "@/components/button-link/ButtonLink";
import {
  fullPlanId,
  newRunHref,
  planHref,
  scenarioHref,
} from "@/components/catalog/catalog-routes";
import { SeverityChip } from "@/components/catalog/severity-chip/SeverityChip";
import { PageHeader } from "@/components/page-header/PageHeader";
import { Fact } from "@/components/targets/target-facts/TargetFacts";
import { useApiQuery } from "@/data/api-session/use-api-query";
import { Panel } from "@/design-system/panel/Panel";
import { Skeleton } from "@/design-system/skeleton/Skeleton";
import { ErrorState } from "@/design-system/state-block/StateBlock";

import { ProblemState } from "../../_catalog-targets/ProblemState";

const linkClassName = "text-telemetry-blue hover:underline";

function BackToCatalog() {
  return (
    <Link href="/catalog/" className={`self-center text-label-lg ${linkClassName}`}>
      Go to the catalog
    </Link>
  );
}

function ScenarioDetail({ scenarioId }: { scenarioId: string }) {
  const plans = useApiQuery("/catalog/plans");
  if (plans.isError) {
    return (
      <ProblemState
        placement="page"
        title="The catalog could not be read"
        error={plans.error}
        onRetry={() => void plans.refetch()}
      />
    );
  }
  if (plans.data === undefined) {
    return <Skeleton label="Loading the scenario" className="h-64 w-full" />;
  }
  const plan = plans.data.plans.find((entry) => entry.scenario_ids.includes(scenarioId));
  if (plan === undefined) {
    return (
      <>
        <ErrorState
          placement="page"
          title="Scenario not found"
          reason={`No plan of the catalog lists the scenario ${scenarioId}.`}
          fix="Check the ID, or open the scenario from its plan."
        />
        <BackToCatalog />
      </>
    );
  }
  const siblings = plan.scenario_ids.filter((other) => other !== scenarioId);
  return (
    <>
      <PageHeader
        title={scenarioId}
        job="What this scenario sends, and what it expects from the defense."
        actions={
          <ButtonLink href={newRunHref(plan.category, plan.plan_id)} variant="primary">
            Run scenario
          </ButtonLink>
        }
      />
      <Panel title="Scenario">
        <dl className="grid grid-cols-1 gap-md sm:grid-cols-2 lg:grid-cols-3">
          <Fact term="Plan">
            <Link href={planHref(plan.category, plan.plan_id)} className={linkClassName}>
              {plan.title}
            </Link>
            <span className="block font-mono text-mono-sm text-on-surface-variant">
              {fullPlanId(plan.category, plan.plan_id)}
            </span>
          </Fact>
          <Fact term="Severity">
            <SeverityChip severity={plan.severity} />
          </Fact>
          <Fact term="Plan content hash">
            <span className="break-all font-mono text-mono-sm">{plan.content_hash}</span>
          </Fact>
        </dl>
      </Panel>
      <Panel title="Probes and variants" border="dashed">
        <p className="text-body-md text-on-surface-variant">
          Not available in the web UI yet: the API lists scenario IDs only, not their manifests
          (canary objective, live impact, probes, variants and the reviewed probe text). The
          scenario manifest in the repository has them.
        </p>
      </Panel>
      {siblings.length > 0 && (
        <Panel title="Other scenarios of this plan">
          <ul aria-label="Other scenarios of this plan" className="flex flex-col gap-xs">
            {siblings.map((sibling) => (
              <li key={sibling}>
                <Link
                  href={scenarioHref(sibling)}
                  className={`font-mono text-mono-md ${linkClassName}`}
                >
                  {sibling}
                </Link>
              </li>
            ))}
          </ul>
        </Panel>
      )}
    </>
  );
}

/** One scenario of the catalog, chosen by `?id=`. */
export function ScenarioDetailView() {
  const scenarioId = useSearchParams().get("id");
  if (scenarioId === null || scenarioId === "") {
    return (
      <>
        <ErrorState
          placement="page"
          title="No scenario chosen"
          reason="This address does not name a scenario."
          fix="Open a scenario from its plan in the catalog."
        />
        <BackToCatalog />
      </>
    );
  }
  return <ScenarioDetail scenarioId={scenarioId} />;
}
