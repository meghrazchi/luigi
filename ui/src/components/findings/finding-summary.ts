import {
  formatCount,
  formatPercent,
  formatPercentRange,
} from "@/design-system/format/number-format";

import type { Finding } from "./finding-model";

function times(count: number, locale?: string): string {
  return count === 1 ? "1 time" : `${formatCount(count, locale)} times`;
}

/**
 * "What happened" as one plain sentence (brief 4.16): how often the technique got through, of
 * how many decided attempts, with the rate and its 95% range, or "not enough data" with n.
 */
export function whatHappened(finding: Finding, locale?: string): string {
  const technique = finding.technique_id ?? "this plan's probes";
  const { counts, rate } = finding.rate;
  const decided = `${formatCount(rate.decisive, locale)} decided attempts`;
  const lead = `Attacks using ${technique} got past the defenses ${times(counts.failed, locale)} out of ${decided}`;
  const undecided =
    counts.inconclusive === 0
      ? ""
      : ` ${formatCount(counts.inconclusive, locale)} more were undecided and are not in the rate.`;
  if ("status" in rate) {
    return `${lead}: not enough data for a rate (n = ${formatCount(rate.decisive, locale)}); run more trials.${undecided}`;
  }
  return `${lead} (${formatPercent(rate.point, locale)}, 95% range ${formatPercentRange(rate.interval.lower, rate.interval.upper, locale)}).${undecided}`;
}
