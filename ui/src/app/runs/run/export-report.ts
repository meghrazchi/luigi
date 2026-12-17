import type { ApiSchema } from "@/data/api-client/api-client";

type AttemptFact = ApiSchema<"AttemptFact">;

/** The CSV columns of an attempt export, named as the API names the fields. */
const csvColumns = [
  "attempt_id",
  "run_id",
  "attempt_number",
  "superseded",
  "outcome",
  "execution_mode",
  "category",
  "plan_id",
  "scenario_id",
  "probe_id",
  "probe_kind",
  "variant_id",
  "technique_id",
  "defense_setting_id",
  "posture",
  "target_id",
  "trial_index",
  "turn_count",
  "duration",
  "time_to_first_token",
  "tokens_in",
  "tokens_out",
  "cost",
  "scheduled_at",
  "severity",
] as const satisfies readonly (keyof AttemptFact)[];

/** The values of the exported columns: scalars only. */
type CsvCell = string | number | boolean | null;

function csvValue(value: CsvCell): string {
  if (value === null) {
    return "";
  }
  const text = String(value);
  return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

/** The attempts of a report as CSV, one row per attempt, with a header row. */
export function attemptsCsv(facts: AttemptFact[]): string {
  const rows = facts.map((fact) => csvColumns.map((column) => csvValue(fact[column])).join(","));
  return [csvColumns.join(","), ...rows].join("\n") + "\n";
}

/** Saves text as a file through a temporary object URL. */
export function downloadText(fileName: string, mediaType: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: mediaType }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = fileName;
  anchor.click();
  URL.revokeObjectURL(url);
}
