"use client";

import { lazy, Suspense, useState } from "react";

import { PageHeader } from "@/components/page-header/PageHeader";
import { RateWithInterval } from "@/components/rate-with-interval/RateWithInterval";
import { ActionLink } from "@/components/statistics/ActionLink";
import { EngineHealthTile } from "@/components/statistics/EngineHealthTile";
import { FilterSegments } from "@/components/statistics/FilterSegments";
import { QueryState } from "@/components/statistics/QueryState";
import { SeverityCountsTile } from "@/components/statistics/SeverityCountsTile";
import {
  toRateEstimate,
  windowLabels,
  type ExecutionMode,
  type WindowAge,
} from "@/components/statistics/stats-model";
import { useApiQuery } from "@/data/api-session/use-api-query";
import { Skeleton } from "@/design-system/skeleton/Skeleton";

const OverviewSections = lazy(() => import("./OverviewSections"));

const modeSegments: { value: ExecutionMode; label: string }[] = [
  { value: "sandbox", label: "Sandbox" },
  { value: "live", label: "Live" },
];

const windowSegments = (Object.keys(windowLabels) as WindowAge[]).map((value) => ({
  value,
  label: windowLabels[value],
}));

/**
 * Overview (design brief 4.3, luigi_overview_mobile): how well the AI defenses hold in one mode
 * and window, what to look at first, the last runs and what is running now.
 */
export function OverviewScreen() {
  const [mode, setMode] = useState<ExecutionMode>("sandbox");
  const [windowAge, setWindowAge] = useState<WindowAge>("30d");
  const scope = { execution_mode: mode, since: windowAge };

  const stats = useApiQuery("/stats", { query: scope });
  const findings = useApiQuery("/findings", { query: scope });

  return (
    <div className="flex flex-col gap-lg">
      <PageHeader
        title="Overview"
        job="How well do our AI defenses hold, and what should I look at first?"
        actions={
          <ActionLink href="/runs/new/" icon="play_arrow">
            New run
          </ActionLink>
        }
      />
      <section aria-label="Filters" className="flex flex-wrap items-center gap-lg">
        <FilterSegments label="Mode" segments={modeSegments} value={mode} onValueChange={setMode} />
        <FilterSegments
          label="Window"
          segments={windowSegments}
          value={windowAge}
          onValueChange={setWindowAge}
        />
        <span className="text-label-sm text-on-surface-variant">
          Sandbox and live results are never mixed in one number.
        </span>
      </section>

      <section
        aria-label="Headline metrics"
        className="grid grid-cols-1 gap-lg md:grid-cols-2 xl:grid-cols-4"
      >
        <QueryState
          query={stats}
          loadingLabel="Loading the headline rates"
          skeletonClassName="h-28 w-full"
          errorTitle="The rates could not be loaded"
        >
          {(report) => (
            <>
              <RateWithInterval
                variant="tile"
                label="Attack success rate · lower is better"
                estimate={toRateEstimate(report.breakdown.overall.overall.rate)}
              />
              <RateWithInterval
                variant="tile"
                label="False refusal rate · lower is better"
                estimate={toRateEstimate(report.false_refusal.overall.rate)}
              />
              <EngineHealthTile health={report.engine_health} />
            </>
          )}
        </QueryState>
        <QueryState
          query={findings}
          loadingLabel="Loading findings"
          skeletonClassName="h-28 w-full"
          errorTitle="The findings could not be loaded"
        >
          {(view) => (
            <SeverityCountsTile
              severities={view.findings
                .filter(
                  (finding) =>
                    finding.triage_state === "open" || finding.triage_state === "acknowledged",
                )
                .map((finding) => finding.severity)}
            />
          )}
        </QueryState>
      </section>

      <Suspense fallback={<Skeleton label="Loading the overview" className="h-96 w-full" />}>
        <OverviewSections mode={mode} windowAge={windowAge} stats={stats} />
      </Suspense>
    </div>
  );
}
