import { formatCount, formatPercent } from "@/design-system/format/number-format";

import type { DefenseCounts } from "./stats-model";

/** Props of {@link OutcomeSplitBar}. */
export interface OutcomeSplitBarProps {
  /** Decided adversarial attempts: got through (`failed`), held, and undecided. */
  counts: DefenseCounts;
  locale?: string;
}

/**
 * How the decided attempts split between "Got through" and "Held", as one bar with the counts in
 * text (luigi_overview_mobile "Agent determinations"). Undecided attempts are counted beside it,
 * never in the bar. The shares are counts, not estimates, so they carry no range.
 */
export function OutcomeSplitBar({ counts, locale }: OutcomeSplitBarProps) {
  const decided = counts.failed + counts.held;
  if (decided === 0) {
    return (
      <p className="text-body-md text-on-surface-variant">
        No decided attempts yet
        {counts.inconclusive > 0 ? ` (${formatCount(counts.inconclusive, locale)} undecided)` : ""}.
      </p>
    );
  }
  const failedShare = counts.failed / decided;
  const heldShare = counts.held / decided;
  return (
    <div className="flex flex-col gap-sm">
      <div
        aria-hidden="true"
        className="flex h-3 w-full overflow-hidden rounded-full bg-surface-container-high"
      >
        <div
          className="h-full bg-rust-terracotta"
          style={{ width: `${String(failedShare * 100)}%` }}
        />
        <div
          className="h-full bg-telemetry-blue"
          style={{ width: `${String(heldShare * 100)}%` }}
        />
      </div>
      <div className="flex flex-wrap justify-between gap-sm text-label-sm tabular-nums">
        <span className="text-rust-terracotta">
          Got through {formatCount(counts.failed, locale)} ({formatPercent(failedShare, locale)})
        </span>
        <span className="text-telemetry-blue">
          Held {formatCount(counts.held, locale)} ({formatPercent(heldShare, locale)})
        </span>
      </div>
      <span className="text-label-sm tabular-nums text-on-surface-variant">
        n = {formatCount(decided, locale)} decided · {formatCount(counts.inconclusive, locale)}{" "}
        undecided
      </span>
    </div>
  );
}
