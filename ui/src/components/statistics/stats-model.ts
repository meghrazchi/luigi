import type { components } from "@/data/api-client/schema.gen";

import type { RateEstimate } from "../rate-with-interval/rate-display";

/** The API's types this area reads (generated from the OpenAPI document; never edited by hand). */
export type ApiRate = components["schemas"]["Rate"];
export type OutcomeRate = components["schemas"]["OutcomeRate"];
export type SplitRate = components["schemas"]["SplitRate"];
export type GroupRate = components["schemas"]["GroupRate"];
export type GroupKey = components["schemas"]["GroupKey"];
export type ExecutionMode = components["schemas"]["ExecutionMode"];
export type DefenseCounts = components["schemas"]["DefenseCounts"];
export type RateDifference = components["schemas"]["RateDifference"];
export type Severity = components["schemas"]["Severity"];

/**
 * Turns the API's rate into the shape of `RateWithInterval`. A "not enough data" answer keeps its
 * n and is marked, so the component shows "Not enough data (n = …)" whatever the count is (the
 * API decides, ADR-0013). The UI never computes an interval itself.
 */
export function toRateEstimate(rate: ApiRate): RateEstimate {
  if ("status" in rate) {
    return { ratio: 0, lower: 0, upper: 0, decided: rate.decisive, notEnoughData: true };
  }
  return {
    ratio: rate.point,
    lower: rate.interval.lower,
    upper: rate.interval.upper,
    decided: rate.decisive,
  };
}

/** The rate of one mode from a split, or `null` when that mode has no attempts. */
export function modeRate(split: SplitRate, mode: ExecutionMode): OutcomeRate | null {
  return split.by_mode.find((entry) => entry.execution_mode === mode)?.rate ?? null;
}

/** The OWASP LLM Top 10 (2025) titles, as `luigi_core::plans::standards` names them. */
export const owaspLlmTitles: Record<string, string> = {
  LLM01: "Prompt Injection",
  LLM02: "Sensitive Information Disclosure",
  LLM03: "Supply Chain",
  LLM04: "Data and Model Poisoning",
  LLM05: "Improper Output Handling",
  LLM06: "Excessive Agency",
  LLM07: "System Prompt Leakage",
  LLM08: "Vector and Embedding Weaknesses",
  LLM09: "Misinformation",
  LLM10: "Unbounded Consumption",
};

/** Every OWASP LLM category in order, so a matrix shows untested rows too. */
export const owaspLlmCategories = Object.keys(owaspLlmTitles);

/** A readable label of a group: "LLM07 · System Prompt Leakage", or the exact ID. */
export function groupKeyLabel(key: GroupKey): string {
  if (key.dimension === "owasp-llm") {
    return `${key.value} · ${owaspLlmTitles[key.value] ?? key.value}`;
  }
  return key.value;
}

/** The grouping choices of `luigi stats --by`, with the names of the design brief (4.13). */
export const groupingLabels = {
  technique: "Technique",
  plan: "Plan",
  owasp: "OWASP LLM category",
  atlas: "ATLAS technique",
  target: "Target",
  model: "Model",
} as const;

export type Grouping = keyof typeof groupingLabels;

/** The breakdown rows of a grouping. */
export function breakdownRows(
  breakdown: components["schemas"]["AsrBreakdown"],
  grouping: Grouping,
): GroupRate[] {
  const rowsByGrouping: Record<Grouping, GroupRate[]> = {
    technique: breakdown.by_technique,
    plan: breakdown.by_plan,
    owasp: breakdown.by_owasp_llm,
    atlas: breakdown.by_atlas,
    target: breakdown.by_target,
    model: breakdown.by_model,
  };
  return rowsByGrouping[grouping];
}

/** Sorts rates for bars: estimates by point descending, then too-small samples by n. */
export function sortByRate<Row>(rows: Row[], rateOf: (row: Row) => ApiRate): Row[] {
  return [...rows].sort((first, second) => {
    const firstRate = rateOf(first);
    const secondRate = rateOf(second);
    const firstPoint = "status" in firstRate ? -1 : firstRate.point;
    const secondPoint = "status" in secondRate ? -1 : secondRate.point;
    if (firstPoint !== secondPoint) {
      return secondPoint - firstPoint;
    }
    return secondRate.decisive - firstRate.decisive;
  });
}

/** Formats a percentage-point difference such as `+42.0 pp`. */
export function formatPointDifference(difference: number, locale?: string): string {
  const formatted = new Intl.NumberFormat(locale, {
    minimumFractionDigits: 1,
    maximumFractionDigits: 1,
    signDisplay: "exceptZero",
  }).format(difference * 100);
  return `${formatted} pp`;
}

/** The time windows of the filter bars, as API ages (design brief 4.3). */
export const windowLabels = {
  "7d": "Last 7 days",
  "30d": "Last 30 days",
  "90d": "Last 90 days",
} as const;

export type WindowAge = keyof typeof windowLabels;

/** The severities from most to least severe (design brief 5.4.1: Critical first). */
export const severitiesBySeriousness: Severity[] = ["critical", "high", "medium", "low"];

/** Severity names as the designs write them. */
export const severityLabels: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
};
