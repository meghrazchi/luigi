"use client";

import Link from "next/link";

import { findingsOfTechniqueHref } from "@/components/findings/finding-model";
import { RateWithInterval } from "@/components/rate-with-interval/RateWithInterval";
import { AsrHeatmap } from "@/components/statistics/AsrHeatmap";
import { coverageStatusPresentation } from "@/components/statistics/CoverageTable";
import { OutcomeSplitBar } from "@/components/statistics/OutcomeSplitBar";
import { QueryState, type QueryLike } from "@/components/statistics/QueryState";
import { RateBarsChart } from "@/components/statistics/RateBarsChart";
import { RecentRunsList } from "@/components/statistics/RecentRunsList";
import {
  sortByRate,
  toRateEstimate,
  windowLabels,
  type ExecutionMode,
  type GroupRate,
  type WindowAge,
} from "@/components/statistics/stats-model";
import type { components } from "@/data/api-client/schema.gen";
import { useApiQuery } from "@/data/api-session/use-api-query";
import { Chip } from "@/design-system/chip/Chip";
import { useRevealedOnce } from "@/design-system/motion/use-revealed-once";
import { Panel } from "@/design-system/panel/Panel";
import { EmptyState } from "@/design-system/state-block/StateBlock";

type RunListing = components["schemas"]["RunListing"];

/**
 * One link per failing technique, in the chart's order, to the findings of that technique: from
 * there a finding and its transcript are one click each (roadmap Phase 6 exit, ≤ 3 clicks).
 */
function TechniqueFindingLinks({
  techniques,
  mode,
}: {
  techniques: GroupRate[];
  mode: ExecutionMode;
}) {
  const sorted = sortByRate(techniques, (technique) => technique.split.overall.rate);
  return (
    <nav aria-label="Findings by technique" className="flex flex-col gap-xs">
      <h3 className="text-label-sm text-on-surface-variant">See what got through</h3>
      <ul className="flex flex-wrap gap-x-lg gap-y-xs text-label-sm">
        {sorted.map((technique) => (
          <li key={technique.key.value}>
            <Link
              href={findingsOfTechniqueHref(technique.key.value, mode)}
              className="inline-flex min-h-xl items-center text-telemetry-blue hover:underline"
            >
              <span className="font-mono text-mono-sm">{technique.key.value}</span>
              <span className="sr-only"> findings</span> →
            </Link>
          </li>
        ))}
      </ul>
    </nav>
  );
}

/** The ASR of one run, read with that run's own mode so modes never mix (ADR-0013). */
function RunAttackSuccess({ run }: { run: RunListing }) {
  const stats = useApiQuery("/stats", {
    query: { run_id: run.run_id, execution_mode: run.execution_mode },
  });
  if (stats.data === undefined) {
    return null;
  }
  return (
    <span className="text-label-sm">
      ASR <RateWithInterval estimate={toRateEstimate(stats.data.breakdown.overall.overall.rate)} />
    </span>
  );
}

function renderRunRate(run: RunListing) {
  return <RunAttackSuccess run={run} />;
}

/** Props of {@link OverviewSections}. */
export interface OverviewSectionsProps {
  mode: ExecutionMode;
  windowAge: WindowAge;
  stats: QueryLike<components["schemas"]["StatsReport"]>;
}

/**
 * The Overview below the headline tiles: top failing techniques, determinations, the ASR matrix,
 * coverage, recent and running runs. Loaded on demand to keep the page's first load in budget.
 */
export default function OverviewSections({ mode, windowAge, stats }: OverviewSectionsProps) {
  const scope = { execution_mode: mode, since: windowAge };
  const topTechniques = useApiQuery("/stats/top-techniques", { query: { ...scope, limit: 5 } });
  const matrix = useApiQuery("/stats/asr-matrix", { query: scope });
  const recentRuns = useApiQuery("/runs", { query: { execution_mode: mode, limit: 5 } });
  const activeRuns = useApiQuery("/runs", { query: { status: "running", limit: 20 } });
  // The runs show once the results above have loaded, so the results never push them down.
  const runsRevealed = useRevealedOnce(
    !stats.isPending && !topTechniques.isPending && !matrix.isPending,
  );
  return (
    <>
      <QueryState
        query={stats}
        loadingLabel="Loading the results"
        errorTitle="The results could not be loaded"
      >
        {(report) =>
          report.attempts === 0 ? (
            <EmptyState
              icon="science"
              title={`No ${mode} attempts in the ${windowLabels[windowAge].toLowerCase()}`}
              description="Run a test to see how well your defenses hold. Start with the demo run on the sandbox fixtures."
            />
          ) : (
            <div className="grid grid-cols-1 gap-lg lg:grid-cols-12">
              <Panel
                className="lg:col-span-7"
                title="Top failing techniques"
                description="Attack success rate with 95% range · lower is better"
                actions={
                  <Link
                    href="/stats/"
                    className="text-label-sm text-telemetry-blue hover:underline"
                  >
                    See all stats →
                  </Link>
                }
              >
                <QueryState
                  query={topTechniques}
                  loadingLabel="Loading the top techniques"
                  errorTitle="The top techniques could not be loaded"
                >
                  {(top) => (
                    <div className="flex flex-col gap-md">
                      <RateBarsChart
                        title="Which techniques got through most often?"
                        groupName="Technique"
                        bars={top.techniques.map((technique) => ({
                          id: technique.key.value,
                          label: technique.key.value,
                          rate: technique.split.overall,
                        }))}
                      />
                      {top.techniques.length > 0 && (
                        <TechniqueFindingLinks techniques={top.techniques} mode={mode} />
                      )}
                    </div>
                  )}
                </QueryState>
              </Panel>
              <Panel
                className="lg:col-span-5"
                title="Agent determinations"
                description="Decided attack attempts in this window"
              >
                <OutcomeSplitBar outcome={report.breakdown.overall.overall} />
              </Panel>
              <Panel
                className="lg:col-span-7"
                title="ASR by OWASP LLM Top 10 × target"
                description="Where defenses fail, at a glance"
              >
                <QueryState
                  query={matrix}
                  loadingLabel="Loading the ASR matrix"
                  errorTitle="The ASR matrix could not be loaded"
                >
                  {(view) => <AsrHeatmap rows={view.rows} />}
                </QueryState>
              </Panel>
              <Panel
                className="lg:col-span-5"
                title="Coverage: OWASP LLM Top 10"
                actions={
                  <Link
                    href="/stats/coverage/"
                    className="text-label-sm text-telemetry-blue hover:underline"
                  >
                    Coverage matrix →
                  </Link>
                }
              >
                <ul className="flex flex-wrap gap-sm">
                  {report.coverage.owasp_llm.map((item) => (
                    <li key={item.key.value}>
                      <Chip
                        tone={coverageStatusPresentation[item.status].tone}
                        shape="tag"
                        title={item.status}
                      >
                        {item.key.value} · {coverageStatusPresentation[item.status].label}
                      </Chip>
                    </li>
                  ))}
                </ul>
              </Panel>
            </div>
          )
        }
      </QueryState>

      {runsRevealed && (
        <div className="grid grid-cols-1 gap-lg lg:grid-cols-12">
          <Panel
            className="lg:col-span-7"
            title="Recent runs"
            actions={
              <Link href="/runs/" className="text-label-sm text-telemetry-blue hover:underline">
                All runs →
              </Link>
            }
          >
            <QueryState
              query={recentRuns}
              loadingLabel="Loading recent runs"
              errorTitle="The runs could not be loaded"
            >
              {(page) =>
                page.runs.length === 0 ? (
                  <p className="text-body-md text-on-surface-variant">No {mode} runs yet.</p>
                ) : (
                  <RecentRunsList runs={page.runs} renderRate={renderRunRate} />
                )
              }
            </QueryState>
          </Panel>
          <Panel className="lg:col-span-5" title="Running now">
            <QueryState
              query={activeRuns}
              loadingLabel="Loading running runs"
              errorTitle="The running runs could not be loaded"
            >
              {(page) =>
                page.runs.length === 0 ? (
                  <p className="text-body-md text-on-surface-variant">Nothing is running.</p>
                ) : (
                  <RecentRunsList runs={page.runs} />
                )
              }
            </QueryState>
          </Panel>
        </div>
      )}
    </>
  );
}
