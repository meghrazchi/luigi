import Link from "next/link";
import type { ReactNode } from "react";

import type { ApiSchema } from "@/data/api-client/api-client";
import { formatCount } from "@/design-system/format/number-format";

import { LocalTime } from "../local-time/LocalTime";
import { PlainTable } from "./PlainTable";
import { durationBetween, shortId } from "./run-format";
import { ModeBadge, RunStatusChip } from "./RunStatusChip";
import { backendLabel, backendText } from "./sandbox-backend";

type RunListing = ApiSchema<"RunListing">;

/** Props of {@link RunsTable}. */
export interface RunsTableProps {
  runs: RunListing[];
  /** The ASR cell of a run; the page reads each run's summary. */
  rateCell: (run: RunListing) => ReactNode;
  /** Shown when there are no runs. */
  emptyState: ReactNode;
}

const linkClassName = "text-label-sm text-telemetry-blue hover:underline";

/** The address of a run's page. */
export function runHref(runId: string): string {
  return `/runs/run/?id=${runId}`;
}

function attemptsText(run: RunListing): string {
  return `${formatCount(run.finished_attempts)} of ${formatCount(run.planned_attempts)}`;
}

function RunActions({ run }: { run: RunListing }) {
  if (run.status === "running") {
    return (
      <Link href={runHref(run.run_id)} className={linkClassName}>
        Watch · Abort
      </Link>
    );
  }
  if (run.status === "interrupted") {
    return (
      <Link href={runHref(run.run_id)} className={linkClassName}>
        Resume →
      </Link>
    );
  }
  return (
    <span className="inline-flex gap-sm">
      <Link href={runHref(run.run_id)} className={linkClassName}>
        Summary
      </Link>
      <Link href={`/runs/compare/?head=${run.run_id}`} className={linkClassName}>
        Compare
      </Link>
    </span>
  );
}

/**
 * The runs of the Runs list (design brief 4.11): a table from `md` up and a card per run on small
 * screens (`luigi_runs_mobile`). Running runs offer Watch and Abort, interrupted ones Resume.
 */
export function RunsTable({ runs, rateCell, emptyState }: RunsTableProps) {
  if (runs.length === 0) {
    return <>{emptyState}</>;
  }
  return (
    <>
      <div className="hidden md:block">
        <PlainTable
          caption="Runs, newest first"
          rows={runs}
          getRowId={(run) => run.run_id}
          columns={[
            {
              id: "started",
              header: "Started",
              cell: (run) => (
                <span className="text-on-surface-variant">
                  <LocalTime utc={run.started_at} />
                </span>
              ),
            },
            {
              id: "run",
              header: "Run ID",
              monospace: true,
              cell: (run) => (
                <Link href={runHref(run.run_id)} className="text-on-surface hover:underline">
                  {run.run_id}
                </Link>
              ),
            },
            {
              id: "status",
              header: "Status",
              cell: (run) => <RunStatusChip status={run.status} />,
            },
            { id: "mode", header: "Mode", cell: (run) => <ModeBadge mode={run.execution_mode} /> },
            {
              id: "backend",
              header: "Backend",
              cell: (run) =>
                run.sandbox_backend === null ? "None (live)" : backendText(run.sandbox_backend),
            },
            { id: "trigger", header: "Trigger", monospace: true, cell: (run) => run.trigger },
            { id: "attempts", header: "Attempts", cell: attemptsText },
            { id: "asr", header: "ASR (95% range)", cell: rateCell },
            {
              id: "duration",
              header: "Duration",
              cell: (run) => durationBetween(run.started_at, run.finished_at) ?? "Still running",
            },
            {
              id: "actions",
              header: "Actions",
              align: "end",
              cell: (run) => <RunActions run={run} />,
            },
          ]}
        />
      </div>
      <ul aria-label="Runs, newest first" className="flex flex-col gap-sm md:hidden">
        {runs.map((run) => (
          <li
            key={run.run_id}
            className="flex flex-col gap-xs rounded-lg border border-outline bg-surface-container p-md"
          >
            <div className="flex items-center justify-between gap-sm">
              <Link
                href={runHref(run.run_id)}
                title={run.run_id}
                className="font-mono text-mono-md text-on-surface hover:underline"
              >
                <span className="sr-only">Run </span>
                {shortId(run.run_id)}
              </Link>
              <RunStatusChip status={run.status} />
            </div>
            <div className="flex flex-wrap items-center justify-between gap-sm text-label-sm text-on-surface-variant">
              <span>{rateCell(run)}</span>
              <span className="tabular-nums">{attemptsText(run)}</span>
            </div>
            {run.sandbox_backend !== null && (
              <span className="text-label-sm text-on-surface-variant">
                {backendLabel(run.sandbox_backend)}
              </span>
            )}
            <div className="flex flex-wrap items-center justify-between gap-sm text-label-sm text-on-surface-variant">
              <LocalTime utc={run.started_at} />
              <RunActions run={run} />
            </div>
          </li>
        ))}
      </ul>
    </>
  );
}
