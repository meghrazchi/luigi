"use client";

import { AsrHeatmap } from "@/components/statistics/AsrHeatmap";
import { QueryState } from "@/components/statistics/QueryState";
import { RateBarsChart } from "@/components/statistics/RateBarsChart";
import { TradeOffChart } from "@/components/statistics/TradeOffChart";
import { BreakdownTable } from "@/components/statistics/BreakdownTable";
import { DefenseEffectTable } from "@/components/statistics/DefenseEffectTable";
import { UnstableVariantsTable } from "@/components/statistics/UnstableVariantsTable";
import {
  breakdownRows,
  groupingLabels,
  type ExecutionMode,
  type Grouping,
  type WindowAge,
} from "@/components/statistics/stats-model";
import type { ReactNode } from "react";

import type { components } from "@/data/api-client/schema.gen";
import { useApiQuery } from "@/data/api-session/use-api-query";
import { useRevealedOnce } from "@/design-system/motion/use-revealed-once";
import { Panel } from "@/design-system/panel/Panel";

/** Props of {@link StatsSections}. */
export interface StatsSectionsProps {
  report: components["schemas"]["StatsReport"];
  grouping: Grouping;
  mode: ExecutionMode | "both";
  windowAge: WindowAge;
  /** What the page shows after the sections, revealed with them. */
  children?: ReactNode;
}

/**
 * The sections of the stats explorer under the headline rates: top techniques, ASR matrix, breakdown
 * by the chosen grouping, defense effect, unstable variants and the attack success vs false
 * refusal trade-off. Loaded on demand with the table
 * library, out of the page's first load.
 */
export default function StatsSections({
  report,
  grouping,
  mode,
  windowAge,
  children,
}: StatsSectionsProps) {
  // Charts and the matrix read one mode; with "Both" they show sandbox and say so.
  const singleMode: ExecutionMode = mode === "both" ? "sandbox" : mode;
  const singleModeNote = mode === "both" ? " · sandbox only; choose Live for live results" : "";
  const topTechniques = useApiQuery("/stats/top-techniques", {
    query: { since: windowAge, execution_mode: singleMode, limit: 10 },
  });
  const matrix = useApiQuery("/stats/asr-matrix", {
    query: { since: windowAge, execution_mode: singleMode },
  });
  // The sections below show once the chart and matrix have loaded, so they never move.
  const belowRevealed = useRevealedOnce(!topTechniques.isPending && !matrix.isPending);
  return (
    <>
      <div className="grid grid-cols-1 gap-lg lg:grid-cols-12">
        <Panel
          className="lg:col-span-6"
          title="Top techniques"
          description={`Highest attack success rate with 95% range${singleModeNote}`}
        >
          <QueryState
            query={topTechniques}
            loadingLabel="Loading the top techniques"
            errorTitle="The top techniques could not be loaded"
          >
            {(top) => (
              <RateBarsChart
                title="Which techniques got through most often?"
                groupName="Technique"
                heightClassName="h-72"
                bars={top.techniques.map((technique) => ({
                  id: technique.key.value,
                  label: technique.key.value,
                  rate: technique.split.overall,
                }))}
              />
            )}
          </QueryState>
        </Panel>
        <Panel
          className="lg:col-span-6"
          title="ASR by OWASP LLM Top 10 × target"
          description={`Five bins from light to dark${singleModeNote}`}
        >
          <QueryState
            query={matrix}
            loadingLabel="Loading the ASR matrix"
            errorTitle="The ASR matrix could not be loaded"
          >
            {(view) => <AsrHeatmap rows={view.rows} />}
          </QueryState>
        </Panel>
      </div>
      {belowRevealed && (
        <>
          <Panel
            title={`Attack success by ${groupingLabels[grouping].toLowerCase()}`}
            description={
              mode === "both"
                ? "Live vs sandbox: sandbox shows each probe can catch a failure; a clean live result means your app held"
                : "Attack success rate with 95% Wilson range (lower is better)"
            }
          >
            <BreakdownTable
              caption={`Attack success rate by ${groupingLabels[grouping].toLowerCase()}`}
              groupName={groupingLabels[grouping]}
              rows={breakdownRows(report.breakdown, grouping)}
              modes={mode === "both" ? ["sandbox", "live"] : null}
            />
          </Panel>

          <Panel title="Defense effect" description="ASR with defenses off minus on, per technique">
            {mode === "live" ? (
              <p className="text-body-md text-on-surface-variant">
                Live runs test the app as deployed, so there is no on/off comparison.
              </p>
            ) : report.defense_effects.length === 0 ? (
              <p className="text-body-md text-on-surface-variant">
                No technique ran with defenses both on and off in this window.
              </p>
            ) : (
              <DefenseEffectTable effects={report.defense_effects} />
            )}
          </Panel>

          <Panel
            title="Unstable variants"
            description="Variants that both held and got through across trials · Run more trials for narrower ranges"
          >
            {report.unstable.length === 0 ? (
              <p className="text-body-md text-on-surface-variant">
                Every variant gave the same outcome in all its trials.
              </p>
            ) : (
              <UnstableVariantsTable variants={report.unstable} />
            )}
          </Panel>
          <Panel
            title="Attack success vs false refusal trade-off"
            description="Per mode, target and defense setting · lower left is better · sandbox and live are separate points"
          >
            <TradeOffChart points={report.trade_off} />
          </Panel>
          {children}
        </>
      )}
    </>
  );
}
