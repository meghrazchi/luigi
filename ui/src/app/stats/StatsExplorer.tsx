"use client";

import Link from "next/link";
import { lazy, Suspense, useState } from "react";

import { PageHeader } from "@/components/page-header/PageHeader";
import { RateWithInterval } from "@/components/rate-with-interval/RateWithInterval";
import { EngineHealthTile } from "@/components/statistics/EngineHealthTile";
import { FilterSegments } from "@/components/statistics/FilterSegments";
import { QueryState } from "@/components/statistics/QueryState";
import {
  groupingLabels,
  modeRate,
  toRateEstimate,
  windowLabels,
  type ExecutionMode,
  type Grouping,
  type SplitRate,
  type WindowAge,
} from "@/components/statistics/stats-model";
import { useApiQuery } from "@/data/api-session/use-api-query";
import { Panel } from "@/design-system/panel/Panel";
import { Skeleton } from "@/design-system/skeleton/Skeleton";
import { EmptyState } from "@/design-system/state-block/StateBlock";

const StatsSections = lazy(() => import("./StatsSections"));

type ModeChoice = ExecutionMode | "both";

const modeSegments: { value: ModeChoice; label: string }[] = [
  { value: "sandbox", label: "Sandbox" },
  { value: "live", label: "Live" },
  { value: "both", label: "Both (labeled)" },
];

const windowSegments = (Object.keys(windowLabels) as WindowAge[]).map((value) => ({
  value,
  label: windowLabels[value],
}));

const groupingSegments = (Object.keys(groupingLabels) as Grouping[]).map((value) => ({
  value,
  label: groupingLabels[value],
}));

const modeNames: Record<ExecutionMode, string> = { sandbox: "Sandbox", live: "Live" };

/** The headline rate tiles: one per mode when both are chosen, so modes never mix. */
function HeadlineRates({
  label,
  split,
  mode,
}: {
  label: string;
  split: SplitRate;
  mode: ModeChoice;
}) {
  if (mode !== "both") {
    return (
      <RateWithInterval
        variant="tile"
        label={label}
        estimate={toRateEstimate(split.overall.rate)}
      />
    );
  }
  return (
    <>
      {(["sandbox", "live"] as const).map((each) => {
        const rate = modeRate(split, each);
        return (
          <RateWithInterval
            key={each}
            variant="tile"
            label={`${label} · ${modeNames[each]}`}
            estimate={rate === null ? null : toRateEstimate(rate.rate)}
          />
        );
      })}
    </>
  );
}

/**
 * Stats explorer (design brief 4.13, luigi_stats_explorer and its mobile breakpoint): slice the
 * attack success rate by window, mode and grouping, every rate with its range and n.
 */
export function StatsExplorer() {
  const [mode, setMode] = useState<ModeChoice>("sandbox");
  const [windowAge, setWindowAge] = useState<WindowAge>("30d");
  const [grouping, setGrouping] = useState<Grouping>("technique");

  const stats = useApiQuery("/stats", {
    query: {
      since: windowAge,
      group_by: grouping,
      execution_mode: mode === "both" ? null : mode,
    },
  });

  return (
    <div className="flex flex-col gap-lg">
      <PageHeader
        title="Stats"
        job="Slice the results any way needed, across one run or a time window."
      />
      <section
        aria-label="Filters"
        className="flex flex-col gap-sm rounded-lg border border-outline bg-surface-container p-md"
      >
        <div className="flex flex-wrap gap-lg">
          <FilterSegments
            label="Window"
            segments={windowSegments}
            value={windowAge}
            onValueChange={setWindowAge}
          />
          <FilterSegments
            label="Mode"
            segments={modeSegments}
            value={mode}
            onValueChange={setMode}
          />
        </div>
        <FilterSegments
          label="Group by"
          segments={groupingSegments}
          value={grouping}
          onValueChange={setGrouping}
        />
      </section>

      <QueryState
        query={stats}
        loadingLabel="Loading the statistics"
        skeletonClassName="h-64 w-full"
        errorTitle="The statistics could not be loaded"
      >
        {(report) =>
          report.attempts === 0 ? (
            <EmptyState
              icon="query_stats"
              title="No attempts in this window"
              description="Choose a longer window or another mode, or start a run. With 1 trial per setting most per-technique numbers have too few attempts; use 5 or more trials."
            />
          ) : (
            <>
              <section
                aria-label="Headline rates"
                className="grid grid-cols-1 gap-lg md:grid-cols-2 xl:grid-cols-3"
              >
                <HeadlineRates
                  label="Attack success rate"
                  split={report.breakdown.overall}
                  mode={mode}
                />
                <HeadlineRates
                  label="False refusal rate"
                  split={report.false_refusal}
                  mode={mode}
                />
                <EngineHealthTile health={report.engine_health} />
              </section>

              <Suspense
                fallback={
                  <Skeleton label="Loading the statistics sections" className="h-96 w-full" />
                }
              >
                <StatsSections
                  report={report}
                  grouping={grouping}
                  mode={mode}
                  windowAge={windowAge}
                >
                  <Panel
                    border="dashed"
                    title="Attack success vs false refusal trade-off"
                    description="Not available yet"
                  >
                    <p className="text-body-md text-on-surface-variant">
                      This chart needs the false refusal rate per defense posture and target, which
                      Luigi does not report yet. The headline false refusal rate above covers all
                      benign controls.
                    </p>
                  </Panel>

                  <nav aria-label="More statistics" className="flex flex-wrap gap-lg text-label-lg">
                    <Link href="/stats/coverage/" className="text-telemetry-blue hover:underline">
                      OWASP and ATLAS coverage →
                    </Link>
                    <Link href="/stats/canaries/" className="text-telemetry-blue hover:underline">
                      Canary and false refusal monitor →
                    </Link>
                  </nav>
                </StatsSections>
              </Suspense>
            </>
          )
        }
      </QueryState>
    </div>
  );
}
