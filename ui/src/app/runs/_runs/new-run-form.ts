import { defaultModel, type RunModel } from "@/components/runs/run-model";
import type { ApiSchema } from "@/data/api-client/api-client";

/** What the person typed in New run. Numbers stay text until they are checked. */
export interface NewRunFields {
  category: string;
  /** The selected plans; every runnable plan of the category by default. */
  plans: string[];
  /** Every runnable plan of the category, to tell "all" from a narrowed selection. */
  runnablePlanCount: number;
  trials: string;
  parallel: string;
  seed: string;
  /** The model behind the fixtures (ADR-0069 e, ADR-0078); Mock by default. */
  model: RunModel;
}

/** The problems of the fields, by field; empty when the run can be planned. */
export type NewRunErrors = Partial<Record<"plans" | "trials" | "parallel" | "seed", string>>;

/** The default of "Attempts in parallel" (design brief 4.6, the CLI's default). */
export const defaultParallel = "32";

const seedPattern = /^[0-9a-f]{16}$/;

function positiveInteger(text: string): number | undefined {
  if (!/^\d+$/.test(text.trim())) {
    return undefined;
  }
  const value = Number(text.trim());
  return value >= 1 && value <= 4_294_967_295 ? value : undefined;
}

/**
 * Checks the fields and builds the API request. With every plan selected the request names none,
 * which is the whole category, as `luigi run --category` without `--plan`. The request is only
 * meant to be sent when `valid` is true; invalid numbers are left out of it.
 */
export function buildRunRequest(fields: NewRunFields): {
  request: ApiSchema<"RunRequest">;
  errors: NewRunErrors;
  valid: boolean;
} {
  const errors: NewRunErrors = {};
  if (fields.plans.length === 0) {
    errors.plans = "Select at least one plan.";
  }
  const trials = fields.trials.trim() === "" ? null : positiveInteger(fields.trials);
  if (trials === undefined) {
    errors.trials = "Enter a whole number of 1 or more, or leave it empty for each scenario's own.";
  }
  const parallel = positiveInteger(fields.parallel);
  if (parallel === undefined) {
    errors.parallel = "Enter a whole number of 1 or more.";
  }
  const seed = fields.seed.trim();
  if (seed !== "" && !seedPattern.test(seed)) {
    errors.seed = "A seed is 16 lowercase hex digits, such as a037c46aaffd7235.";
  }
  const narrowed = fields.plans.length < fields.runnablePlanCount;
  return {
    request: {
      category: fields.category,
      plans: narrowed ? [...fields.plans].sort() : [],
      scenarios: [],
      trials: trials ?? null,
      parallel: parallel ?? null,
      seed: seed === "" || errors.seed !== undefined ? null : seed,
      model: fields.model,
    },
    errors,
    valid: Object.keys(errors).length === 0,
  };
}

/** The same run as a CLI command (design brief 4.6 "Copy as CLI command"). */
export function cliCommand(request: ApiSchema<"RunRequest">): string {
  const parts = ["luigi run", `--category ${request.category}`];
  request.plans.forEach((plan) => parts.push(`--plan ${plan}`));
  if (request.trials !== null) {
    parts.push(`--trials ${String(request.trials)}`);
  }
  if (request.seed !== null) {
    parts.push(`--seed ${request.seed}`);
  }
  if (request.parallel !== null) {
    parts.push(`--parallel ${String(request.parallel)}`);
  }
  if (request.model !== null && request.model !== defaultModel) {
    parts.push(`--model ${request.model}`);
  }
  return parts.join(" ");
}
