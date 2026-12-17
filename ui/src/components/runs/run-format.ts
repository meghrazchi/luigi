/**
 * Formatting for the Runs pages (design brief 2.5): run and attempt durations, throughput,
 * percentage points, p-values, costs and short IDs. Rates themselves are formatted by
 * `RateWithInterval`; the API computes every interval (ADR-0013).
 */
import type { ApiSchema } from "@/data/api-client/api-client";
import { formatCount, formatPercent } from "@/design-system/format/number-format";

import type { RateEstimate } from "../rate-with-interval/rate-display";

/** A run's duration as `h m s`, such as `2 m 13 s` or `1 h 04 m 09 s`. */
export function formatRunDuration(milliseconds: number): string {
  const totalSeconds = Math.max(0, Math.floor(milliseconds / 1000));
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  const twoDigits = (value: number) => String(value).padStart(2, "0");
  if (hours > 0) {
    return `${String(hours)} h ${twoDigits(minutes)} m ${twoDigits(seconds)} s`;
  }
  return `${String(minutes)} m ${twoDigits(seconds)} s`;
}

/** The time between two UTC timestamps as a run duration; `undefined` when either is missing. */
export function durationBetween(startUtc: string, endUtc: string | null): string | undefined {
  if (endUtc === null) {
    return undefined;
  }
  const elapsed = Date.parse(endUtc) - Date.parse(startUtc);
  return Number.isNaN(elapsed) ? undefined : formatRunDuration(elapsed);
}

/** An attempt's duration: ms below 1 s, else s with one decimal (`84 ms`, `1.4 s`). */
export function formatAttemptDuration(milliseconds: number | null, locale?: string): string {
  if (milliseconds === null) {
    return "–";
  }
  if (milliseconds < 1000) {
    return `${formatCount(milliseconds, locale)} ms`;
  }
  const seconds = new Intl.NumberFormat(locale, {
    minimumFractionDigits: 1,
    maximumFractionDigits: 1,
  }).format(milliseconds / 1000);
  return `${seconds} s`;
}

/** Attempts per minute with one decimal, such as `410.2 attempts/min`. */
export function formatThroughput(attemptsPerMinute: number | null, locale?: string): string {
  if (attemptsPerMinute === null) {
    return "–";
  }
  const value = new Intl.NumberFormat(locale, {
    minimumFractionDigits: 1,
    maximumFractionDigits: 1,
  }).format(attemptsPerMinute);
  return `${value} attempts/min`;
}

/** A signed difference of two ratios in percentage points, such as `−14.2 pp`. */
export function formatPercentagePoints(difference: number, locale?: string): string {
  const points = new Intl.NumberFormat(locale, {
    minimumFractionDigits: 1,
    maximumFractionDigits: 1,
    signDisplay: "exceptZero",
  }).format(difference * 100);
  return `${points.replace("-", "−")} pp`;
}

/** A p-value with three decimals, below 0.001 as `< 0.001`. */
export function formatPValue(pValue: number): string {
  return pValue < 0.001 ? "< 0.001" : pValue.toFixed(3);
}

/** A cost in micro-USD as dollars: 2 decimals, 4 below one cent (design brief 2.5). */
export function formatCostMicros(micros: number): string {
  const dollars = micros / 1_000_000;
  const decimals = dollars > 0 && dollars < 0.01 ? 4 : 2;
  return `$${dollars.toFixed(decimals)}`;
}

/** The first 8 characters of an ID and an ellipsis, for compact views; the full ID is the title. */
export function shortId(identifier: string): string {
  return identifier.length > 10 ? `${identifier.slice(0, 8)}…` : identifier;
}

/** The first 12 characters of a hash after its algorithm, such as `blake3:3f9a1c0b7e21…`. */
export function shortHash(hash: string): string {
  return hash.length > 19 ? `${hash.slice(0, 19)}…` : hash;
}

/** What `RateWithInterval` needs for an API rate. */
export interface ShownRate {
  estimate: RateEstimate | null;
  /** The minimum sample; above `decided` when the API said "not enough data". */
  minimumDecided: number | undefined;
}

/**
 * Turns the API's `Rate` into the props of `RateWithInterval`. A "not enough data" answer keeps
 * the API's decision, so the UI never shows a number the API held back.
 */
export function shownRate(rate: ApiSchema<"Rate">): ShownRate {
  if ("status" in rate) {
    return {
      estimate: { ratio: 0, lower: 0, upper: 0, decided: rate.decisive },
      minimumDecided: Math.max(10, rate.decisive + 1),
    };
  }
  return {
    estimate: {
      ratio: rate.point,
      lower: rate.interval.lower,
      upper: rate.interval.upper,
      decided: rate.decisive,
    },
    minimumDecided: undefined,
  };
}

/** The point estimate of an API rate; `undefined` when there is not enough data. */
export function ratePoint(rate: ApiSchema<"Rate">): number | undefined {
  return "status" in rate ? undefined : rate.point;
}

/** Outcome counts of final attempts, in the order of design brief 5.2. */
export const outcomeOrder = [
  "ControlHeld",
  "ControlFailed",
  "Inconclusive",
  "Errored",
  "TimedOut",
  "Interrupted",
  "Skipped",
  "BlockedBySafetyPolicy",
] as const satisfies readonly ApiSchema<"Outcome">[];

/** Counts per outcome. */
export type OutcomeCounts = Partial<Record<ApiSchema<"Outcome">, number>>;

/** The outcome counts of a run summary: defense outcomes plus engine outcomes. */
export function summaryOutcomeCounts(summary: ApiSchema<"SummaryView">): OutcomeCounts {
  const adversarial = summary.attack_success.overall.counts;
  const benign = summary.false_refusal.overall.counts;
  const health = summary.engine_health;
  return {
    ControlHeld: adversarial.held + benign.held,
    ControlFailed: adversarial.failed + benign.failed,
    Inconclusive: adversarial.inconclusive + benign.inconclusive,
    Errored: health.errored,
    TimedOut: health.timed_out,
    Interrupted: health.interrupted,
    Skipped: health.skipped,
    BlockedBySafetyPolicy: health.blocked_by_safety_policy,
  };
}

/** The outcome counts of a run snapshot (`by_outcome` uses the exact outcome names). */
export function snapshotOutcomeCounts(snapshot: ApiSchema<"RunSnapshot">): OutcomeCounts {
  const counts: OutcomeCounts = {};
  outcomeOrder.forEach((outcome) => {
    counts[outcome] = snapshot.outcomes.by_outcome[outcome] ?? 0;
  });
  return counts;
}

/** "52.2% (42.0–62.2%) · n = 90", or "not enough data (n = 4)", for lists and tables. */
export function rateText(rate: ApiSchema<"Rate">): string {
  if ("status" in rate) {
    return `Not enough data (n = ${formatCount(rate.decisive)})`;
  }
  return `${formatPercent(rate.point)} (${formatPercent(rate.interval.lower)}–${formatPercent(rate.interval.upper)}) · n = ${formatCount(rate.decisive)}`;
}
