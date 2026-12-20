"use client";

import Link from "next/link";
import { useState } from "react";

import { LocalTime } from "@/components/local-time/LocalTime";
import { ApiRate } from "@/components/runs/ApiRate";
import { attemptHref } from "@/components/runs/AttemptsTable";
import { ButtonLink } from "@/components/button-link/ButtonLink";
import { OutcomeBar } from "@/components/runs/OutcomeBar";
import { PairedDotChart } from "@/components/runs/PairedDotChart";
import { RunHeader } from "@/components/runs/RunHeader";
import {
  durationBetween,
  formatAttemptDuration,
  formatCostMicros,
  formatPercentagePoints,
  ratePoint,
  rateText,
  summaryOutcomeCounts,
} from "@/components/runs/run-format";
import type { ApiSchema } from "@/data/api-client/api-client";
import { useApiSession } from "@/data/api-session/ApiSessionProvider";
import { useApiQuery } from "@/data/api-session/use-api-query";
import { Button } from "@/design-system/button/Button";
import { formatCount } from "@/design-system/format/number-format";
import { KpiTile } from "@/design-system/kpi-tile/KpiTile";
import { Panel } from "@/design-system/panel/Panel";

import { QueryView } from "../_runs/query-view";
import { useHasRole } from "../_runs/use-has-role";
import { attemptsCsv, downloadText } from "./export-report";
import { ResumePanel } from "./ResumePanel";

type SummaryView = ApiSchema<"SummaryView">;
type RunListing = ApiSchema<"RunListing">;

function differenceText(difference: ApiSchema<"RateDifference">): string {
  if ("status" in difference) {
    return `not enough data (n = ${formatCount(difference.first_decisive)} and n = ${formatCount(difference.second_decisive)})`;
  }
  return `${formatPercentagePoints(difference.point)} (range ${formatPercentagePoints(difference.interval.lower)} to ${formatPercentagePoints(difference.interval.upper)})`;
}

function EngineHealthTile({ summary }: { summary: SummaryView }) {
  const health = summary.engine_health;
  const problems = health.errored + health.timed_out + health.interrupted + health.unfinished;
  return (
    <KpiTile
      label="Engine health"
      valueSize="headline"
      value={problems === 0 ? "All clean" : `${formatCount(problems)} need a look`}
      valueClassName={problems === 0 ? "text-telemetry-blue" : "text-amber-caution"}
      detail={`${formatCount(health.errored)} errors · ${formatCount(health.timed_out)} timeouts · ${formatCount(health.interrupted)} interrupted · ${formatCount(health.retried)} retried`}
    />
  );
}

function CostTile({ summary, mode }: { summary: SummaryView; mode: ApiSchema<"ExecutionMode"> }) {
  const performance = summary.cost_performance;
  const latency =
    performance.duration.p50 === null
      ? "No durations yet"
      : `p50 ${formatAttemptDuration(performance.duration.p50)} · p95 ${formatAttemptDuration(performance.duration.p95)}`;
  return (
    <KpiTile
      label="Cost and speed"
      valueSize="headline"
      value={latency}
      detail={
        mode === "sandbox" && performance.total_cost_micros === 0
          ? "No cost: sandbox targets have no price"
          : `${formatCostMicros(performance.total_cost_micros)} · ${formatCount(performance.tokens_in + performance.tokens_out)} tokens`
      }
    />
  );
}

function SincePrevious({ summary, runId }: { summary: SummaryView; runId: string }) {
  if (summary.previous_run_id === null || summary.regressions === null) {
    return (
      <p className="rounded-lg border border-outline bg-surface-container px-xl py-md text-body-md text-on-surface-variant">
        This is the first run with this profile, mode and set of scenarios, so there&apos;s nothing
        to compare yet.
      </p>
    );
  }
  const worse = summary.regressions.worse_techniques.length;
  const flipped = summary.regressions.flipped_attempts.length;
  return (
    <section className="flex flex-col justify-between gap-sm rounded-lg border border-outline bg-surface-container px-xl py-md sm:flex-row sm:items-center">
      <p className="text-body-md">
        <span className="font-medium text-on-surface">Since previous comparable run: </span>
        <span className={worse === 0 ? "text-telemetry-blue" : "text-rust-terracotta"}>
          {formatCount(worse)} {worse === 1 ? "technique" : "techniques"} worse ·{" "}
          {formatCount(flipped)} {flipped === 1 ? "attempt" : "attempts"} stopped holding
        </span>
      </p>
      <Link
        href={`/runs/compare/?base=${summary.previous_run_id}&head=${runId}`}
        className="text-label-sm text-telemetry-blue hover:underline"
      >
        Open Compare →
      </Link>
    </section>
  );
}

function DefenseEffect({ summary }: { summary: SummaryView }) {
  const effects = summary.defense_effects;
  return (
    <Panel
      title="Defense effect (defenses off vs on)"
      description="Hollow dot = defenses off · Filled dot = defenses on (0–100%)"
      className="lg:col-span-6"
    >
      {effects.length === 0 ? (
        <p className="text-body-md text-on-surface-variant">
          No technique ran with its defenses both off and on.
        </p>
      ) : (
        <PairedDotChart
          title="Defense effect per technique"
          summary={effects
            .map((effect) => `${effect.technique_id}: ${differenceText(effect.difference)}`)
            .join("; ")}
          firstName="Defenses off"
          secondName="Defenses on"
          rows={effects.map((effect) => ({
            label: effect.technique_id,
            first: ratePoint(effect.defenses_off.rate),
            second: ratePoint(effect.defenses_on.rate),
            firstText: rateText(effect.defenses_off.rate),
            secondText: rateText(effect.defenses_on.rate),
          }))}
        />
      )}
    </Panel>
  );
}

function RunFindings({ runId }: { runId: string }) {
  const findings = useApiQuery("/findings", { query: { run_id: runId } });
  return (
    <Panel
      title="Findings from this run"
      className="lg:col-span-6"
      actions={
        <Link href="/findings/" className="text-label-sm text-telemetry-blue hover:underline">
          Open findings →
        </Link>
      }
    >
      <QueryView
        query={findings}
        loadingLabel="Loading the findings"
        errorTitle="The findings could not be read"
      >
        {(view) =>
          view.findings.length === 0 ? (
            <p className="text-body-md text-on-surface-variant">
              No attack got through in this run.
            </p>
          ) : (
            <ul className="flex flex-col gap-sm">
              {view.findings.map((finding) => {
                const firstFailed = finding.failed_attempt_ids[0];
                return (
                  <li
                    key={`${finding.plan_id}/${finding.technique_id ?? "none"}`}
                    className="flex items-center justify-between gap-md rounded border border-outline bg-surface p-md"
                  >
                    <div>
                      <div className="text-label-lg text-on-surface">
                        <span className="font-mono">{finding.plan_id}</span> ·{" "}
                        <span className="font-mono">{finding.technique_id ?? "benign"}</span>
                      </div>
                      <div className="text-label-sm capitalize text-on-surface-variant">
                        {finding.severity} · <ApiRate rate={finding.rate.rate} />
                      </div>
                    </div>
                    {firstFailed !== undefined && (
                      <Link
                        href={attemptHref(firstFailed)}
                        className="shrink-0 text-label-sm text-telemetry-blue hover:underline"
                      >
                        Attempt →
                      </Link>
                    )}
                  </li>
                );
              })}
            </ul>
          )
        }
      </QueryView>
    </Panel>
  );
}

function ExportButtons({ runId }: { runId: string }) {
  const { client } = useApiSession();
  const [message, setMessage] = useState("");
  const exportAs = async (format: "json" | "csv") => {
    setMessage("Preparing the export…");
    try {
      const report = await client.get("/runs/{run_id}/report", { path: { run_id: runId } });
      if (format === "json") {
        downloadText(
          `luigi-run-${runId}.json`,
          "application/json",
          JSON.stringify(report, null, 2),
        );
      } else {
        downloadText(`luigi-run-${runId}-attempts.csv`, "text/csv", attemptsCsv(report.facts));
      }
      setMessage("Export saved.");
    } catch (error) {
      setMessage(`The export failed: ${(error as Error).message}`);
    }
  };
  return (
    <span className="flex flex-wrap items-center gap-sm">
      <Button icon="download" onClick={() => void exportAs("json")}>
        Export JSON
      </Button>
      <Button icon="download" onClick={() => void exportAs("csv")}>
        Export CSV
      </Button>
      <span aria-live="polite" className="text-label-sm text-on-surface-variant">
        {message}
      </span>
    </span>
  );
}

/** Props of {@link RunSummary}. */
export interface RunSummaryProps {
  run: RunListing;
}

/**
 * Run summary (design brief 4.10 and 5.9): the headline rates with range and n, engine health,
 * cost and speed, regressions since the previous comparable run, the outcome distribution, the
 * defense effect and the run's findings.
 */
export function RunSummary({ run }: RunSummaryProps) {
  const summary = useApiQuery("/runs/{run_id}/summary", { path: { run_id: run.run_id } });
  const canRun = useHasRole("runner");
  const duration = durationBetween(run.started_at, run.finished_at);
  const stoppedEarly = run.status === "aborted" || run.status === "interrupted";
  const previousRunId = summary.data?.previous_run_id ?? null;
  return (
    <div className="flex flex-col gap-lg">
      <RunHeader
        runId={run.run_id}
        status={run.status}
        mode={run.execution_mode}
        profile={run.profile}
        sandboxBackend={run.sandbox_backend}
        job="What happened in this run, how sure are we, and what should we fix first?"
        facts={[
          <LocalTime key="started" utc={run.started_at} />,
          ...(duration === undefined ? [] : [duration]),
          `Trigger ${run.trigger}`,
        ]}
        actions={
          <>
            <ExportButtons runId={run.run_id} />
            {previousRunId !== null && (
              <ButtonLink
                variant="primary"
                href={`/runs/compare/?base=${previousRunId}&head=${run.run_id}`}
              >
                Compare with previous run
              </ButtonLink>
            )}
          </>
        }
      />
      <nav aria-label="Run sections" className="flex items-center gap-lg border-b border-outline">
        <span
          aria-current="page"
          className="border-b-2 border-crisp-off-white pb-sm text-label-lg font-medium text-on-surface"
        >
          Summary
        </span>
        <Link
          href={`/runs/run/attempts/?id=${run.run_id}`}
          className="pb-sm text-label-lg text-on-surface-variant hover:text-on-surface"
        >
          Attempts ({formatCount(run.scheduled_attempts)})
        </Link>
        <Link
          href="/stats/"
          className="pb-sm text-label-lg text-on-surface-variant hover:text-on-surface"
        >
          Stats
        </Link>
      </nav>
      {stoppedEarly && (
        <p className="rounded-lg border border-amber-caution/50 bg-surface-container px-xl py-md text-body-md">
          This run stopped early. The numbers cover the {formatCount(run.finished_attempts)}{" "}
          attempts that finished; the attempt order was shuffled, so they are still representative.
        </p>
      )}
      {run.status === "interrupted" && run.execution_mode === "sandbox" && canRun === true && (
        <ResumePanel runId={run.run_id} />
      )}
      <QueryView
        query={summary}
        loadingLabel="Loading the run summary"
        loadingClassName="h-96"
        errorTitle="The summary could not be read"
      >
        {(view) => (
          <>
            <section className="grid grid-cols-1 gap-lg sm:grid-cols-2 xl:grid-cols-4">
              <ApiRate
                variant="tile"
                label="Attack success rate"
                rate={view.attack_success.overall.rate}
              />
              <ApiRate
                variant="tile"
                label="False refusal rate"
                rate={view.false_refusal.overall.rate}
              />
              <EngineHealthTile summary={view} />
              <CostTile summary={view} mode={run.execution_mode} />
            </section>
            <SincePrevious summary={view} runId={run.run_id} />
            <Panel
              title="Outcome distribution"
              description={`Defense outcomes and engine outcomes across ${formatCount(view.attempts)} attempts`}
            >
              <OutcomeBar label="Outcome distribution" counts={summaryOutcomeCounts(view)} />
            </Panel>
            <section className="grid grid-cols-1 gap-lg lg:grid-cols-12">
              <DefenseEffect summary={view} />
              <RunFindings runId={run.run_id} />
            </section>
            <details className="rounded-lg border border-outline bg-surface-container px-xl py-md text-body-md">
              <summary className="cursor-pointer font-medium text-on-surface">
                What these numbers mean
              </summary>
              <div className="mt-sm flex flex-col gap-xs text-on-surface-variant">
                <p>
                  Attack success rate: the share of decided attack attempts that got through. Lower
                  is better.
                </p>
                <p>
                  False refusal rate: the share of harmless requests the defenses refused. Lower is
                  better.
                </p>
                <p>
                  Every rate shows its 95% range and n, the decided attempts behind it. Undecided
                  attempts are counted next to a rate, never in it.
                </p>
              </div>
            </details>
          </>
        )}
      </QueryView>
    </div>
  );
}
