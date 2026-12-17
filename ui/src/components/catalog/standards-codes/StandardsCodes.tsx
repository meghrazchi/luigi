import { Chip } from "@/design-system/chip/Chip";

import { owaspLlmTitles } from "../../statistics/stats-model";

/** The standards fields of a catalog plan (ADR-0066 c). */
export interface PlanStandards {
  owasp_llm: string[];
  atlas_techniques: string[];
  standards_mapping: "mapped" | "unmapped";
}

/** Props of {@link StandardsCodes}. */
export interface StandardsCodesProps {
  plan: PlanStandards;
  /** `compact` shows the codes only (tables); `full` adds the OWASP titles (plan page). */
  variant?: "compact" | "full";
}

/**
 * A plan's OWASP LLM Top 10 (2025) categories and MITRE ATLAS techniques, as its `Standards`
 * line names them. A plan without either says "Unmapped": the UI never guesses a mapping.
 */
export function StandardsCodes({ plan, variant = "compact" }: StandardsCodesProps) {
  if (plan.standards_mapping === "unmapped") {
    return (
      <span className="text-label-sm text-on-surface-variant" title="No OWASP LLM or ATLAS code">
        Unmapped
      </span>
    );
  }
  return (
    <span className="flex flex-wrap items-center gap-xs">
      {plan.owasp_llm.map((code) => {
        const title = owaspLlmTitles[code] ?? code;
        return (
          <Chip key={code} tone="info" shape="tag" title={`OWASP ${code} · ${title}`}>
            {variant === "full" ? `${code} · ${title}` : code}
          </Chip>
        );
      })}
      {plan.atlas_techniques.map((technique) => (
        <span
          key={technique}
          title={`MITRE ATLAS ${technique}`}
          className="font-mono text-mono-sm text-on-surface-variant"
        >
          {technique}
        </span>
      ))}
    </span>
  );
}
