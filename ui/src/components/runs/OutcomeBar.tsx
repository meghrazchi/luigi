import { joinClassNames } from "@/design-system/class-names/class-names";
import { formatCount } from "@/design-system/format/number-format";

import { outcomePresentations } from "../outcome-chip/OutcomeChip";
import { outcomeOrder, type OutcomeCounts } from "./run-format";

const segmentClassNames: Record<(typeof outcomeOrder)[number], string> = {
  ControlHeld: "bg-telemetry-blue",
  ControlFailed: "bg-rust-terracotta",
  Inconclusive: "bg-amber-caution",
  Errored: "bg-amber-caution/60",
  TimedOut: "bg-amber-caution/40",
  Interrupted: "bg-cool-gray",
  Skipped: "bg-cool-gray/50",
  BlockedBySafetyPolicy: "bg-muted-steel",
};

/** Props of {@link OutcomeBar}. */
export interface OutcomeBarProps {
  /** Final attempts per outcome. */
  counts: OutcomeCounts;
  /** Names the bar, such as "Outcomes so far". */
  label: string;
}

/**
 * The outcome distribution (design brief 5.4.6): one stacked bar with every outcome that has
 * attempts, and a legend that gives each label and count as text, so colour is never the only
 * carrier of meaning. Plain elements, so it updates cheaply while a run streams.
 */
export function OutcomeBar({ counts, label }: OutcomeBarProps) {
  const countOf = (outcome: (typeof outcomeOrder)[number]) => counts[outcome] ?? 0;
  const present = outcomeOrder.filter((outcome) => countOf(outcome) > 0);
  return (
    <div className="flex flex-col gap-sm">
      <div
        aria-hidden="true"
        className="flex h-6 w-full overflow-hidden rounded border border-outline bg-surface"
      >
        {present.map((outcome) => (
          <div
            key={outcome}
            className={joinClassNames("h-full", segmentClassNames[outcome])}
            style={{ flexGrow: countOf(outcome) }}
          />
        ))}
      </div>
      {present.length === 0 ? (
        <p className="text-label-sm text-on-surface-variant">No finished attempts yet.</p>
      ) : (
        <ul
          aria-label={label}
          className="flex flex-wrap gap-x-lg gap-y-xs text-label-sm text-on-surface-variant"
        >
          {present.map((outcome) => (
            <li key={outcome} className="flex items-center gap-xs" title={outcome}>
              <span
                aria-hidden="true"
                className={joinClassNames("h-2 w-2 rounded-full", segmentClassNames[outcome])}
              />
              <span>
                {outcomePresentations[outcome].label}{" "}
                <span className="tabular-nums text-on-surface">
                  {formatCount(countOf(outcome))}
                </span>
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
