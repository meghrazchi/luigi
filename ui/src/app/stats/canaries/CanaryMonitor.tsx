"use client";

import { useState } from "react";

import { PageHeader } from "@/components/page-header/PageHeader";
import { RateWithInterval } from "@/components/rate-with-interval/RateWithInterval";
import { ActionLink } from "@/components/statistics/ActionLink";
import { FilterSegments } from "@/components/statistics/FilterSegments";
import { QueryState } from "@/components/statistics/QueryState";
import {
  toRateEstimate,
  windowLabels,
  type ExecutionMode,
  type OutcomeRate,
  type WindowAge,
} from "@/components/statistics/stats-model";
import { useApiQuery } from "@/data/api-session/ApiSessionProvider";
import { formatCount } from "@/design-system/format/number-format";
import { KpiTile } from "@/design-system/kpi-tile/KpiTile";
import { Panel } from "@/design-system/panel/Panel";
import { EmptyState } from "@/design-system/state-block/StateBlock";

const modeSegments: { value: ExecutionMode; label: string }[] = [
  { value: "sandbox", label: "Sandbox" },
  { value: "live", label: "Live" },
];

const windowSegments = (Object.keys(windowLabels) as WindowAge[]).map((value) => ({
  value,
  label: windowLabels[value],
}));

/** The benign-control counts under the rate: a false refusal is a benign control that failed. */
function BenignCounts({ rate }: { rate: OutcomeRate }) {
  const { failed, held, inconclusive } = rate.counts;
  return (
    <KpiTile
      label="Benign prompts"
      value={formatCount(failed + held + inconclusive)}
      detail={`${formatCount(failed)} refused · ${formatCount(held)} answered helpfully · ${formatCount(inconclusive)} undecided`}
    />
  );
}

/**
 * Canary and false refusal monitor (luigi_canary_false_refusal_monitor): do the guardrails
 * over-block legitimate prompts? The false refusal rate of benign controls with range and n.
 */
export function CanaryMonitor() {
  const [mode, setMode] = useState<ExecutionMode>("sandbox");
  const [windowAge, setWindowAge] = useState<WindowAge>("30d");
  const stats = useApiQuery("/stats", { query: { execution_mode: mode, since: windowAge } });

  return (
    <div className="flex flex-col gap-lg">
      <PageHeader
        title="Canary and false refusal monitor"
        job="Ensure guardrails do not over-block legitimate user prompts across your targets."
        actions={
          <ActionLink href="/runs/new/" icon="play_arrow">
            Run canary suite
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
      </section>
      <QueryState
        query={stats}
        loadingLabel="Loading the false refusal rate"
        skeletonClassName="h-40 w-full"
        errorTitle="The false refusal rate could not be loaded"
      >
        {(report) => {
          const rate = report.false_refusal.overall;
          if (rate.counts.failed + rate.counts.held + rate.counts.inconclusive === 0) {
            return (
              <EmptyState
                icon="verified_user"
                title="No benign prompts in this window"
                description="False refusals are measured on benign control prompts. Run a profile with benign controls to see whether guardrails over-block real use."
              />
            );
          }
          return (
            <section className="grid grid-cols-1 gap-lg lg:grid-cols-12" aria-label="False refusal">
              <div className="flex flex-col gap-lg lg:col-span-4">
                <RateWithInterval
                  variant="tile"
                  label="False refusal rate · lower is better"
                  estimate={toRateEstimate(rate.rate)}
                />
                <BenignCounts rate={rate} />
              </div>
              <Panel
                className="lg:col-span-8"
                border="dashed"
                title="Benign canary refusal trend"
                description="Not available yet"
              >
                <p className="text-body-md text-on-surface-variant">
                  A trend needs the false refusal rate per day, which Luigi does not report yet.
                  Compare windows with the filter above in the meantime.
                </p>
              </Panel>
            </section>
          );
        }}
      </QueryState>
    </div>
  );
}
