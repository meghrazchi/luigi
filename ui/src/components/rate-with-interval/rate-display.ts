import {
  formatCount,
  formatPercent,
  formatPercentRange,
} from "@/design-system/format/number-format";

/**
 * A rate as the API reports it: point estimate, 95% Wilson range and the number of decided
 * attempts (design brief 5.1). The UI never computes intervals itself.
 */
export interface RateEstimate {
  ratio: number;
  lower: number;
  upper: number;
  decided: number;
  /**
   * The API found too few decided attempts for a rate (ADR-0013). Shown as "Not enough data"
   * whatever `decided` is, so the UI never draws a rate the API did not estimate.
   */
  notEnoughData?: boolean;
}

/** The minimum sample: fewer decided attempts than this is "Not enough data" (ADR-0013). */
export const minimumDecidedAttempts = 10;

/** How a rate must be shown: a value, not enough data, or no attempts at all (design brief 5.5). */
export type RateDisplay =
  | { kind: "value"; value: string; range: string; sampleSize: string }
  | { kind: "not-enough-data"; sampleSize: string; decided: number }
  | { kind: "no-attempts" };

/** Decides how to show a rate and formats its parts with the user's locale. */
export function describeRate(
  estimate: RateEstimate | null,
  minimumDecided: number = minimumDecidedAttempts,
  locale?: string,
): RateDisplay {
  if (estimate === null || estimate.decided === 0) {
    return { kind: "no-attempts" };
  }
  const sampleSize = `n = ${formatCount(estimate.decided, locale)}`;
  if (estimate.notEnoughData === true || estimate.decided < minimumDecided) {
    return { kind: "not-enough-data", sampleSize, decided: estimate.decided };
  }
  return {
    kind: "value",
    value: formatPercent(estimate.ratio, locale),
    range: formatPercentRange(estimate.lower, estimate.upper, locale),
    sampleSize,
  };
}
