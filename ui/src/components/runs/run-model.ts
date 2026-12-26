/**
 * The model behind the fixtures of a sandbox run (ADR-0069 e, ADR-0078): `mock`, the mock LLM
 * inside each fixture, or `local`, the pinned local model. Live runs use their target's model.
 */
import type { ApiSchema } from "@/data/api-client/api-client";

/** A model behind the fixtures, as the API names it. */
export type RunModel = ApiSchema<"RunModel">;

/** The default model, as `luigi run` without `--model`. */
export const defaultModel: RunModel = "mock";

/** How every local-model run profile starts (`LOCAL_MODEL_PROFILE_PREFIX` in `luigi-core`). */
const localModelProfilePrefix = "firecracker-local-model: ";

const modelNames: Record<RunModel, string> = { mock: "Mock", local: "Local" };

/** The display name of a model, such as `Local`. */
export function modelLabel(model: RunModel): string {
  return modelNames[model];
}

/** The model a sandbox run recorded in its profile, read as `RunModel::from_run_profile` reads it. */
export function modelOfProfile(profile: string): RunModel {
  return profile.startsWith(localModelProfilePrefix) ? "local" : "mock";
}
