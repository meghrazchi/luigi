import Link from "next/link";
import type { ReactNode } from "react";

import type { ApiSchema } from "@/data/api-client/api-client";
import { Chip } from "@/design-system/chip/Chip";
import { formatCount } from "@/design-system/format/number-format";

import { LocalTime } from "../local-time/LocalTime";
import { OutcomeChip } from "../outcome-chip/OutcomeChip";
import { PlainTable } from "./PlainTable";
import { formatAttemptDuration } from "./run-format";

type AttemptFact = ApiSchema<"AttemptFact">;

/** The address of an attempt's page. */
export function attemptHref(attemptId: string): string {
  return `/runs/attempt/?id=${attemptId}`;
}

/** "Try 2" with a "superseded" chip when a retry replaced it (design brief 4.12.1). */
export function TryCell({
  attempt,
}: {
  attempt: Pick<AttemptFact, "attempt_number" | "superseded">;
}) {
  return (
    <span className="inline-flex items-center gap-xs">
      {attempt.attempt_number}
      {attempt.superseded && (
        <Chip tone="neutral" shape="tag" title="A retry replaced this attempt; it does not count">
          superseded
        </Chip>
      )}
    </span>
  );
}

/** Props of {@link AttemptsTable}. */
export interface AttemptsTableProps {
  attempts: AttemptFact[];
  emptyState: ReactNode;
}

/** One page of a run's attempts (design brief 4.12.1); each row opens the attempt. */
export function AttemptsTable({ attempts, emptyState }: AttemptsTableProps) {
  return (
    <PlainTable
      caption="Attempts"
      rows={attempts}
      getRowId={(attempt) => attempt.attempt_id}
      emptyState={emptyState}
      columns={[
        {
          id: "outcome",
          header: "Outcome",
          cell: (attempt) =>
            attempt.outcome === null ? (
              <Chip tone="neutral" icon="schedule">
                Unfinished
              </Chip>
            ) : (
              <OutcomeChip outcome={attempt.outcome} />
            ),
        },
        {
          id: "attempt",
          header: "Attempt ID",
          monospace: true,
          cell: (attempt) => (
            <Link
              href={attemptHref(attempt.attempt_id)}
              className="text-on-surface hover:underline"
            >
              {attempt.attempt_id}
            </Link>
          ),
        },
        {
          id: "scenario",
          header: "Scenario",
          monospace: true,
          cell: (attempt) => attempt.scenario_id,
        },
        { id: "variant", header: "Variant", cell: (attempt) => attempt.variant_id },
        {
          id: "technique",
          header: "Technique",
          monospace: true,
          cell: (attempt) => attempt.technique_id ?? "benign control",
        },
        { id: "defense", header: "Defense", cell: (attempt) => attempt.defense_setting_id },
        { id: "try", header: "Try", cell: (attempt) => <TryCell attempt={attempt} /> },
        { id: "target", header: "Target", monospace: true, cell: (attempt) => attempt.target_id },
        {
          id: "duration",
          header: "Duration",
          cell: (attempt) => formatAttemptDuration(attempt.duration),
        },
        {
          id: "tokens",
          header: "Tokens in / out",
          cell: (attempt) =>
            `${formatCount(attempt.tokens_in)} / ${formatCount(attempt.tokens_out)}`,
        },
        {
          id: "scheduled",
          header: "Scheduled",
          cell: (attempt) => <LocalTime utc={attempt.scheduled_at} />,
        },
        {
          id: "open",
          header: "Transcript",
          align: "end",
          cell: (attempt) => (
            <Link
              href={attemptHref(attempt.attempt_id)}
              className="text-label-sm text-telemetry-blue hover:underline"
            >
              Open<span className="sr-only"> attempt {attempt.attempt_id}</span> →
            </Link>
          ),
        },
      ]}
    />
  );
}
