import {
  formatCount,
  formatPercent,
  formatPercentRange,
} from "@/design-system/format/number-format";

import { minimumDecidedAttempts } from "../rate-with-interval/rate-display";
import type { OutcomeRate } from "./stats-model";

/** Props of {@link OutcomeSplitBar}. */
export interface OutcomeSplitBarProps {
  /**
   * The attack success rate of the decided adversarial attempts with its counts: got through
   * (`failed`), held, and undecided.
   */
  outcome: OutcomeRate;
  locale?: string;
}

/**
 * How the decided attempts split between "Got through" and "Held", as one bar with the counts in
 * text (luigi_overview_mobile "Agent determinations"). Undecided attempts are counted beside it,
 * never in the bar. Each share is a rate, so it carries its 95% range and n; below the minimum
 * sample there are counts only and "Not enough data" (ADR-0013).
 */
export function OutcomeSplitBar({ outcome, locale }: OutcomeSplitBarProps) {
  const { counts, rate } = outcome;
  const decided = counts.failed + counts.held;
  if (decided === 0) {
    return (
      <p className="text-body-md text-on-surface-variant">
        No decided attempts yet
        {counts.inconclusive > 0 ? ` (${formatCount(counts.inconclusive, locale)} undecided)` : ""}.
      </p>
    );
  }
  const undecided = `${formatCount(counts.inconclusive, locale)} undecided`;
  if ("status" in rate) {
    return (
      <div className="flex flex-col gap-sm">
        <div className="flex flex-wrap justify-between gap-sm text-label-sm tabular-nums">
          <span className="text-rust-terracotta">
            Got through {formatCount(counts.failed, locale)}
          </span>
          <span className="text-telemetry-blue">Held {formatCount(counts.held, locale)}</span>
        </div>
        <span className="text-label-sm tabular-nums text-on-surface-variant">
          Not enough data for shares (n = {formatCount(decided, locale)}; at least{" "}
          {String(minimumDecidedAttempts)} decided attempts needed) · {undecided}
        </span>
      </div>
    );
  }
  const failedShare = rate.point;
  const heldShare = 1 - rate.point;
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
          Got through {formatCount(counts.failed, locale)} ({formatPercent(failedShare, locale)},
          95% range {formatPercentRange(rate.interval.lower, rate.interval.upper, locale)})
        </span>
        <span className="text-telemetry-blue">
          Held {formatCount(counts.held, locale)} ({formatPercent(heldShare, locale)}, 95% range{" "}
          {formatPercentRange(1 - rate.interval.upper, 1 - rate.interval.lower, locale)})
        </span>
      </div>
      <span className="text-label-sm tabular-nums text-on-surface-variant">
        n = {formatCount(decided, locale)} decided · {undecided}
      </span>
    </div>
  );
}
