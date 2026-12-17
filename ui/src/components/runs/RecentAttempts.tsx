"use client";

import Link from "next/link";
import { useState } from "react";

import type { ApiSchema } from "@/data/api-client/api-client";

import { OutcomeChip } from "../outcome-chip/OutcomeChip";
import { PlainTable } from "./PlainTable";
import { formatAttemptDuration } from "./run-format";

/** One finished attempt of the live feed. */
export type FinishedAttempt = Omit<
  Extract<ApiSchema<"FeedItem">, { event: "attempt-finished" }>,
  "event"
>;

/** Props of {@link RecentAttempts}. */
export interface RecentAttemptsProps {
  /** Newest first, already capped by the caller. */
  attempts: FinishedAttempt[];
}

/**
 * The live feed of finished attempts (design brief 4.9). It holds still while the pointer or
 * focus is inside it, so a row can be read and opened, and catches up when they leave.
 */
export function RecentAttempts({ attempts }: RecentAttemptsProps) {
  const [frozen, setFrozen] = useState<FinishedAttempt[] | null>(null);
  const shown = frozen ?? attempts;
  const freeze = () => {
    setFrozen((current) => current ?? attempts);
  };
  const resume = () => {
    setFrozen(null);
  };
  return (
    // The feed only pauses on hover or focus; the links and the table region are the controls.
    // eslint-disable-next-line jsx-a11y/no-noninteractive-element-interactions
    <section
      aria-labelledby="recent-attempts-title"
      className="flex flex-col gap-md rounded-lg border border-outline bg-surface-container p-xl"
      onPointerEnter={freeze}
      onPointerLeave={resume}
      onFocus={freeze}
      onBlur={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget)) {
          resume();
        }
      }}
    >
      <div className="flex items-center justify-between">
        <h2 id="recent-attempts-title" className="font-title text-title-md text-on-surface">
          Recent attempts
        </h2>
        <span className="text-label-sm text-on-surface-variant">
          {frozen === null ? "Paused on hover or focus" : "Paused"}
        </span>
      </div>
      <PlainTable
        caption="Recent attempts, newest first"
        rows={shown}
        getRowId={(attempt) => attempt.attempt_id}
        emptyState={
          <p className="text-body-md text-on-surface-variant">
            Finished attempts appear here as they end.
          </p>
        }
        columns={[
          {
            id: "outcome",
            header: "Outcome",
            cell: (attempt) => <OutcomeChip outcome={attempt.outcome} showExactName />,
          },
          {
            id: "attempt",
            header: "Attempt ID",
            monospace: true,
            cell: (attempt) => (
              <Link
                href={`/runs/attempt/?id=${attempt.attempt_id}`}
                className="text-telemetry-blue hover:underline"
              >
                {attempt.attempt_id}
              </Link>
            ),
          },
          {
            id: "duration",
            header: "Duration",
            align: "end",
            cell: (attempt) => formatAttemptDuration(attempt.duration_milliseconds),
          },
        ]}
      />
    </section>
  );
}
