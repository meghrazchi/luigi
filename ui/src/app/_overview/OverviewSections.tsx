"use client";

import Link from "next/link";

import { RateWithInterval } from "@/components/rate-with-interval/RateWithInterval";
import { AsrHeatmap } from "@/components/statistics/AsrHeatmap";
import { coverageStatusPresentation } from "@/components/statistics/CoverageTable";
import { OutcomeSplitBar } from "@/components/statistics/OutcomeSplitBar";
import { QueryState, type QueryLike } from "@/components/statistics/QueryState";
import { RateBarsChart } from "@/components/statistics/RateBarsChart";
import { RecentRunsList } from "@/components/statistics/RecentRunsList";
import {
  toRateEstimate,
  windowLabels,
  type ExecutionMode,
  type WindowAge,
} from "@/components/statistics/stats-model";
import type { components } from "@/data/api-client/schema.gen";
import { useApiQuery } from "@/data/api-session/ApiSessionProvider";
import { Chip } from "@/design-system/chip/Chip";
import { Panel } from "@/design-system/panel/Panel";
import { EmptyState } from "@/design-system/state-block/StateBlock";

type RunListing = components["schemas"]["RunListing"];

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
                    <RateBarsChart
                      title="Which techniques got through most often?"
                      groupName="Technique"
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
                className="lg:col-span-5"
                title="Agent determinations"
                description="Decided attack attempts in this window"
              >
                <OutcomeSplitBar counts={report.breakdown.overall.overall.counts} />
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
    </>
  );
}
