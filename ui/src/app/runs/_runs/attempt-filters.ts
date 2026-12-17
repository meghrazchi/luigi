import type { ApiSchema } from "@/data/api-client/api-client";
import { outcomePresentations } from "@/components/outcome-chip/OutcomeChip";

/** The filters of the Attempts list that travel in the address (design brief 4.12.1). */
export const attemptFilterNames = [
  "outcome",
  "probe_kind",
  "technique",
  "posture",
  "plan",
  "scenario",
  "target",
] as const;

/** One filter's name in the address and the API. */
export type AttemptFilterName = (typeof attemptFilterNames)[number];

/** The active filters, by name. */
export type AttemptFilters = Partial<Record<AttemptFilterName, string>>;

const filterLabels: Record<AttemptFilterName, string> = {
  outcome: "Outcome",
  probe_kind: "Probe kind",
  technique: "Technique",
  posture: "Defense",
  plan: "Plan",
  scenario: "Scenario",
  target: "Target",
};

/** Reads the filters from the address; unknown names and empty values are ignored. */
export function readAttemptFilters(search: URLSearchParams): AttemptFilters {
  const filters: AttemptFilters = {};
  attemptFilterNames.forEach((name) => {
    const value = search.get(name);
    if (value !== null && value !== "") {
      filters[name] = value;
    }
  });
  return filters;
}

/** The address of a run's Attempts list with these filters. */
export function attemptsListHref(
  runId: string,
  filters: AttemptFilters,
  includeSuperseded = false,
): string {
  const search = new URLSearchParams({ id: runId });
  attemptFilterNames.forEach((name) => {
    const value = filters[name];
    if (value !== undefined) {
      search.set(name, value);
    }
  });
  if (includeSuperseded) {
    search.set("superseded", "1");
  }
  return `/runs/run/attempts/?${search.toString()}`;
}

/** "Outcome: Got through" for a filter chip; outcomes use their plain label. */
export function filterChipLabel(name: AttemptFilterName, value: string): string {
  const shown =
    name === "outcome" && value in outcomePresentations
      ? outcomePresentations[value as ApiSchema<"Outcome">].label
      : value;
  return `${filterLabels[name]}: ${shown}`;
}

/** The API query of the filters (the API checks each value and answers 400 for a bad one). */
export function attemptsQuery(filters: AttemptFilters) {
  return {
    outcome: (filters.outcome ?? null) as ApiSchema<"Outcome"> | null,
    probe_kind: (filters.probe_kind ?? null) as ApiSchema<"ProbeKind"> | null,
    technique: filters.technique ?? null,
    posture: (filters.posture ?? null) as ApiSchema<"DefensePosture"> | null,
    plan: filters.plan ?? null,
    scenario: filters.scenario ?? null,
    target: filters.target ?? null,
  };
}
