import type { RateEstimate } from "@/components/rate-with-interval/rate-display";
import { minimumDecidedAttempts } from "@/components/rate-with-interval/rate-display";
import type { ApiSchema } from "@/data/api-client/api-client";

/** A finding as the API lists it: one (plan, technique) pair where an attack got through. */
export type Finding = ApiSchema<"Finding">;
/** A plan's severity, as the API names it. */
export type Severity = ApiSchema<"Severity">;
/** A rate as the API sends it: an estimate with its interval, or not enough data. */
export type ApiRate = ApiSchema<"Rate">;
/** Sandbox or live. */
export type ExecutionMode = ApiSchema<"ExecutionMode">;
/** What a person decided about a finding (ADR-0066 b). */
export type TriageState = ApiSchema<"TriageState">;
/** One stored triage change. */
export type TriageRecord = ApiSchema<"TriageRecord">;
/** A finding marked fixed or accepted-risk that got through again after the mark. */
export type SeenAgain = ApiSchema<"SeenAgain">;

/** Every triage state, in the order a finding usually moves through them. */
export const triageStates: readonly TriageState[] = [
  "open",
  "acknowledged",
  "accepted-risk",
  "fixed",
  "false-positive",
];

const triageLabels: Record<TriageState, string> = {
  open: "Open",
  acknowledged: "Acknowledged",
  "accepted-risk": "Accepted risk",
  fixed: "Fixed",
  "false-positive": "False positive",
};

/** A triage state as people read it. */
export function triageStateLabel(state: TriageState): string {
  return triageLabels[state];
}

/** Whether a change to `state` needs a reason (accepted risk and false positive do). */
export function triageNeedsReason(state: TriageState): boolean {
  return state === "accepted-risk" || state === "false-positive";
}

/** The most characters a triage reason may have (`luigi_core::results::triage`). */
export const maxTriageReasonCharacters = 2000;

/**
 * The State filter of the list: `open` keeps open and acknowledged findings (what "Open findings"
 * counts), `all` keeps every finding, and the other values keep one state.
 */
export type TriageFilter = "open" | "all" | Exclude<TriageState, "open" | "acknowledged">;

/** The State filter's choices, in the order the list offers them. */
export const triageFilters: readonly { value: TriageFilter; label: string }[] = [
  { value: "open", label: "Open, acknowledged" },
  { value: "accepted-risk", label: "Accepted risk" },
  { value: "fixed", label: "Fixed" },
  { value: "false-positive", label: "False positive" },
  { value: "all", label: "All states" },
];

/** Whether a finding in `state` passes the State filter. */
export function matchesTriageFilter(state: TriageState, filter: TriageFilter): boolean {
  if (filter === "all") {
    return true;
  }
  if (filter === "open") {
    return state === "open" || state === "acknowledged";
  }
  return state === filter;
}

/** Severities from the most to the least urgent: the order of the strip and of the list. */
export const severityOrder: readonly Severity[] = ["critical", "high", "medium", "low"];

/** Severity with a capital letter, as the designs show it. */
export function severityLabel(severity: Severity): string {
  return `${severity.charAt(0).toUpperCase()}${severity.slice(1)}`;
}

/** What stands in for `/` in a plan ID and separates the plan from the technique in a key. */
const keySeparator = "~";
/** What stands in for a missing technique in a key. */
const noTechnique = "-";

/**
 * The key of a finding as `GET /findings/{finding_key}` names it: the plan ID with `~` for `/`,
 * then `~` and the technique ID, or `-` without a technique (`luigi_app::finding_detail`).
 */
export function findingKeyOf(planId: string, techniqueId: string | null): string {
  return `${planId.replaceAll("/", keySeparator)}${keySeparator}${techniqueId ?? noTechnique}`;
}

/** The plan and technique of a finding key, or `null` when the key cannot be one. */
export function parseFindingKey(
  key: string,
): { planId: string; techniqueId: string | null } | null {
  const separatorIndex = key.lastIndexOf(keySeparator);
  if (separatorIndex <= 0 || separatorIndex === key.length - 1) {
    return null;
  }
  const planId = key.slice(0, separatorIndex).replaceAll(keySeparator, "/");
  if (!planId.includes("/")) {
    return null;
  }
  const technique = key.slice(separatorIndex + 1);
  return { planId, techniqueId: technique === noTechnique ? null : technique };
}

/** The category folder and plan slug of a plan ID such as `21-ai-ml-llm/01-direct-prompt-injection`. */
export function splitPlanId(planId: string): { category: string; plan: string } {
  const slashIndex = planId.indexOf("/");
  if (slashIndex < 0) {
    return { category: planId, plan: "" };
  }
  return { category: planId.slice(0, slashIndex), plan: planId.slice(slashIndex + 1) };
}

/** What {@link RateWithInterval} needs to show an API rate with its range and n. */
export interface RateDisplayProps {
  estimate: RateEstimate | null;
  minimumDecided: number;
}

/**
 * Turns an API rate into the props of `RateWithInterval`. The API decides when there is not
 * enough data; the UI then shows "Not enough data (n = …)" whatever the count is.
 */
export function rateDisplayProps(rate: ApiRate): RateDisplayProps {
  if ("status" in rate) {
    return {
      estimate: { ratio: 0, lower: 0, upper: 0, decided: rate.decisive, notEnoughData: true },
      minimumDecided: minimumDecidedAttempts,
    };
  }
  return {
    estimate: {
      ratio: rate.point,
      lower: rate.interval.lower,
      upper: rate.interval.upper,
      decided: rate.decisive,
    },
    minimumDecided: Math.min(rate.decisive, minimumDecidedAttempts),
  };
}

/** One row of the findings list, with the plan's title when the catalog knows it. */
export interface FindingRow {
  key: string;
  severity: Severity;
  planId: string;
  category: string;
  /** The plan's title from the catalog; `null` when the catalog could not be read. */
  planTitle: string | null;
  techniqueId: string | null;
  /** Attempts that got through. */
  gotThrough: number;
  rate: ApiRate;
  modes: ExecutionMode[];
  triageState: TriageState;
  /** Set when an attack got through again after the finding was marked fixed or accepted-risk. */
  seenAgain: SeenAgain | null;
}

/** Builds the rows of the list from the API's findings and the catalog's plan titles. */
export function toFindingRows(
  findings: readonly Finding[],
  planTitles: ReadonlyMap<string, string>,
): FindingRow[] {
  return findings.map((finding) => ({
    key: findingKeyOf(finding.plan_id, finding.technique_id),
    severity: finding.severity,
    planId: finding.plan_id,
    category: splitPlanId(finding.plan_id).category,
    planTitle: planTitles.get(finding.plan_id) ?? null,
    techniqueId: finding.technique_id,
    gotThrough: finding.rate.counts.failed,
    rate: finding.rate.rate,
    modes: finding.execution_modes,
    triageState: finding.triage_state,
    seenAgain: finding.seen_again,
  }));
}

/** The CLI order: severity, then most attempts that got through, then plan and technique. */
export function sortFindingRows(rows: readonly FindingRow[]): FindingRow[] {
  return [...rows].sort(
    (first, second) =>
      severityOrder.indexOf(first.severity) - severityOrder.indexOf(second.severity) ||
      second.gotThrough - first.gotThrough ||
      first.key.localeCompare(second.key),
  );
}

/** How many rows have each severity. */
export function countBySeverity(rows: readonly FindingRow[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  rows.forEach((row) => {
    counts[row.severity] += 1;
  });
  return counts;
}

/** The filters of the list; an empty severity set means every severity. */
export interface FindingFilters {
  severities: ReadonlySet<Severity>;
  /** A category folder, or `null` for every category. */
  category: string | null;
  /** A technique ID, or `null` (or left out) for every technique. */
  technique?: string | null;
  /** The State filter; left out for every state. */
  triage?: TriageFilter;
}

/** The rows the filters keep. */
export function filterFindingRows(
  rows: readonly FindingRow[],
  filters: FindingFilters,
): FindingRow[] {
  const technique = filters.technique ?? null;
  const triage = filters.triage ?? "all";
  return rows.filter(
    (row) =>
      (filters.severities.size === 0 || filters.severities.has(row.severity)) &&
      (filters.category === null || row.category === filters.category) &&
      (technique === null || row.techniqueId === technique) &&
      matchesTriageFilter(row.triageState, triage),
  );
}

/** The categories of the rows, sorted. */
export function categoriesOf(rows: readonly FindingRow[]): string[] {
  return [...new Set(rows.map((row) => row.category))].sort();
}

/** The title of a finding: the plan's title, or its ID, with the technique. */
export function findingTitle(row: Pick<FindingRow, "planTitle" | "planId" | "techniqueId">) {
  return `${row.planTitle ?? row.planId} · ${row.techniqueId ?? "no technique"}`;
}

function csvField(value: string | number): string {
  const text = String(value);
  // A leading =, +, - or @ would be read as a formula by spreadsheet programs.
  const guarded = /^[=+\-@]/.test(text) ? `'${text}` : text;
  return `"${guarded.replaceAll('"', '""')}"`;
}

/** The rows as CSV, with every rate's counts and interval, for "Export CSV". */
export function findingRowsToCsv(rows: readonly FindingRow[]): string {
  const header = [
    "finding_key",
    "severity",
    "plan_id",
    "technique_id",
    "got_through",
    "decided",
    "asr",
    "asr_lower",
    "asr_upper",
    "modes",
    "triage_state",
    "seen_again_since",
  ];
  const lines = rows.map((row) => {
    const estimate = "status" in row.rate ? null : row.rate;
    return [
      row.key,
      row.severity,
      row.planId,
      row.techniqueId ?? "",
      row.gotThrough,
      row.rate.decisive,
      estimate === null ? "not enough data" : estimate.point,
      estimate === null ? "" : estimate.interval.lower,
      estimate === null ? "" : estimate.interval.upper,
      row.modes.join(" "),
      row.triageState,
      row.seenAgain?.since ?? "",
    ]
      .map(csvField)
      .join(",");
  });
  return [header.map(csvField).join(","), ...lines].join("\r\n");
}

/** The URL of a finding's detail page, keeping the mode and run of the list. */
export function findingHref(
  page: "detail" | "transcript",
  key: string,
  context: { mode?: ExecutionMode | null; run?: string | null; attempt?: string | null } = {},
): string {
  const search = new URLSearchParams({ key });
  if (context.mode === "live") {
    search.set("mode", "live");
  }
  if (context.run !== undefined && context.run !== null) {
    search.set("run", context.run);
  }
  if (context.attempt !== undefined && context.attempt !== null) {
    search.set("attempt", context.attempt);
  }
  const path = page === "detail" ? "/findings/finding/" : "/findings/finding/transcript/";
  return `${path}?${search.toString()}`;
}

/** The findings list showing one technique only, in a mode (the Overview's top techniques). */
export function findingsOfTechniqueHref(technique: string, mode: ExecutionMode): string {
  const search = new URLSearchParams({ technique });
  if (mode === "live") {
    search.set("mode", "live");
  }
  return `/findings/?${search.toString()}`;
}

/** The URL of an attempt's evidence page. */
export function evidenceHref(attemptId: string): string {
  return `/findings/evidence/?${new URLSearchParams({ attempt: attemptId }).toString()}`;
}

/** The URL of a plan in the catalog. */
export function planHref(planId: string): string {
  const { category, plan } = splitPlanId(planId);
  return `/catalog/plan/?${new URLSearchParams({ category, plan }).toString()}`;
}
