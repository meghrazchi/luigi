import Link from "next/link";
import type { ReactNode } from "react";

import { Chip, type ChipTone } from "@/design-system/chip/Chip";
import { formatCount } from "@/design-system/format/number-format";

import { LocalTime } from "../local-time/LocalTime";
import type { components } from "@/data/api-client/schema.gen";

type RunListing = components["schemas"]["RunListing"];
type RunStatus = components["schemas"]["RunStatus"];

const statusPresentation: Record<RunStatus, { label: string; tone: ChipTone; icon: string }> = {
  running: { label: "Running", tone: "info", icon: "progress_activity" },
  completed: { label: "Completed", tone: "success", icon: "check_circle" },
  aborted: { label: "Aborted", tone: "warning", icon: "stop_circle" },
  interrupted: { label: "Interrupted", tone: "warning", icon: "pause_circle" },
};

/** Props of {@link RecentRunsList}. */
export interface RecentRunsListProps {
  runs: RunListing[];
  /** The rate shown on the right of each run, such as its ASR with range and n. */
  renderRate?: (run: RunListing) => ReactNode;
  timeZone?: string;
  locale?: string;
}

/**
 * Runs as the card list of luigi_overview_mobile: profile, run ID and mode, status, when it
 * started, progress, and a rate slot. Each card opens the run's summary.
 */
export function RecentRunsList({ runs, renderRate, timeZone, locale }: RecentRunsListProps) {
  return (
    <ul className="flex flex-col gap-sm">
      {runs.map((run) => {
        const status = statusPresentation[run.status];
        return (
          <li
            key={run.run_id}
            className="flex flex-col justify-between gap-sm rounded-md border border-outline bg-surface-container p-md sm:flex-row sm:items-center"
          >
            <div className="flex min-w-0 flex-col gap-xs">
              <Link
                href={`/runs/run/?id=${encodeURIComponent(run.run_id)}`}
                className="text-label-lg text-on-surface hover:underline"
              >
                {run.profile}
              </Link>
              <span className="truncate font-mono text-mono-sm text-on-surface-variant">
                {run.run_id} · {run.execution_mode === "live" ? "Live" : "Sandbox"}
              </span>
              <span className="text-label-sm tabular-nums text-on-surface-variant">
                Started <LocalTime utc={run.started_at} timeZone={timeZone} locale={locale} /> ·{" "}
                {formatCount(run.finished_attempts, locale)} of{" "}
                {formatCount(run.planned_attempts, locale)} attempts
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-sm">
              <Chip tone={status.tone} icon={status.icon} title={run.status}>
                {status.label}
              </Chip>
              {renderRate?.(run)}
            </div>
          </li>
        );
      })}
    </ul>
  );
}
