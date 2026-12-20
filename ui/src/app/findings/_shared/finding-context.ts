import type { ExecutionMode } from "@/components/findings/finding-model";

/** Reads search parameters; the subset of `URLSearchParams` the pages use. */
export interface SearchParameterReader {
  get: (name: string) => string | null;
}

/** What the findings pages read from their URL (brief 3.3: static routes, IDs in the query). */
export interface FindingContext {
  key: string | null;
  mode: ExecutionMode;
  run: string | null;
  attempt: string | null;
  /** A technique to show the findings of, as the Overview's top techniques link to them. */
  technique: string | null;
}

function nonEmpty(value: string | null): string | null {
  return value === null || value.trim() === "" ? null : value.trim();
}

/**
 * The finding key, mode (sandbox unless `mode=live`), run, attempt and technique of a findings
 * URL.
 */
export function readFindingContext(searchParams: SearchParameterReader): FindingContext {
  return {
    key: nonEmpty(searchParams.get("key")),
    mode: searchParams.get("mode") === "live" ? "live" : "sandbox",
    run: nonEmpty(searchParams.get("run")),
    attempt: nonEmpty(searchParams.get("attempt")),
    technique: nonEmpty(searchParams.get("technique")),
  };
}

/** The `GET /findings` query of a context: its mode and run. */
export function findingsQueryOf(context: Pick<FindingContext, "mode" | "run">) {
  return context.run === null
    ? { execution_mode: context.mode }
    : { execution_mode: context.mode, run_id: context.run };
}
