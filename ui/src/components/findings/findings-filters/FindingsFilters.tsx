import { useId } from "react";

import { joinClassNames } from "@/design-system/class-names/class-names";
import { formatCount } from "@/design-system/format/number-format";

import {
  severityLabel,
  severityOrder,
  triageFilters,
  type ExecutionMode,
  type Severity,
  type TriageFilter,
} from "../finding-model";

/** Props of {@link FindingsFilters}. */
export interface FindingsFiltersProps {
  /** Findings per severity, before the severity filter. */
  severityCounts: Record<Severity, number>;
  /** The selected severities; empty for all. */
  severities: ReadonlySet<Severity>;
  onToggleSeverity: (severity: Severity) => void;
  onClearSeverities: () => void;
  /** The categories that have findings. */
  categories: string[];
  /** The selected category, or `null` for all. */
  category: string | null;
  onCategoryChange: (category: string | null) => void;
  mode: ExecutionMode;
  onModeChange: (mode: ExecutionMode) => void;
  /** The State filter. */
  triage: TriageFilter;
  onTriageChange: (triage: TriageFilter) => void;
  locale?: string;
}

function pillClassNames(pressed: boolean): string {
  return joinClassNames(
    "rounded-full px-md py-xs text-label-sm",
    pressed
      ? "bg-crisp-off-white font-medium text-deep-slate"
      : "border border-outline bg-surface-container text-on-surface-variant hover:text-on-surface",
  );
}

/**
 * The severity strip (each count is a filter), the category, the mode switch and the state
 * filter of the findings list (designs `findings_list` and `findings_mobile`, brief 4.15).
 * Sandbox is the default mode (brief 2.7).
 */
export function FindingsFilters({
  severityCounts,
  severities,
  onToggleSeverity,
  onClearSeverities,
  categories,
  category,
  onCategoryChange,
  mode,
  onModeChange,
  triage,
  onTriageChange,
  locale,
}: FindingsFiltersProps) {
  const categoryId = useId();
  const triageId = useId();
  const total = severityOrder.reduce((sum, severity) => sum + severityCounts[severity], 0);
  return (
    <section aria-label="Filters" className="flex flex-wrap items-center justify-between gap-sm">
      <div
        role="group"
        aria-label="Severity"
        className="flex flex-wrap items-center gap-xs tabular-nums"
      >
        <button
          type="button"
          aria-pressed={severities.size === 0}
          onClick={onClearSeverities}
          className={pillClassNames(severities.size === 0)}
        >
          All ({formatCount(total, locale)})
        </button>
        {severityOrder.map((severity) => (
          <button
            key={severity}
            type="button"
            aria-pressed={severities.has(severity)}
            onClick={() => {
              onToggleSeverity(severity);
            }}
            className={pillClassNames(severities.has(severity))}
          >
            {severityLabel(severity)} ({formatCount(severityCounts[severity], locale)})
          </button>
        ))}
      </div>
      <div className="flex flex-wrap items-center gap-sm text-label-sm">
        <label htmlFor={categoryId} className="sr-only">
          Category
        </label>
        <select
          id={categoryId}
          value={category ?? ""}
          onChange={(event) => {
            onCategoryChange(event.target.value === "" ? null : event.target.value);
          }}
          className="h-9 rounded-full border border-outline bg-surface-container px-md text-label-sm text-on-surface"
        >
          <option value="">All categories</option>
          {categories.map((name) => (
            <option key={name} value={name}>
              {name}
            </option>
          ))}
        </select>
        <div
          role="group"
          aria-label="Mode"
          className="inline-flex gap-xs rounded-full border border-outline bg-surface-container p-xs"
        >
          {(["sandbox", "live"] as const).map((option) => (
            <button
              key={option}
              type="button"
              aria-pressed={mode === option}
              onClick={() => {
                onModeChange(option);
              }}
              className={joinClassNames(
                "rounded-full px-sm py-0.5 text-label-sm",
                mode === option
                  ? "bg-surface-container-high text-on-surface"
                  : "text-on-surface-variant",
              )}
            >
              {option === "sandbox" ? "Sandbox" : "Live"}
            </button>
          ))}
        </div>
        <label htmlFor={triageId} className="sr-only">
          State
        </label>
        <select
          id={triageId}
          value={triage}
          onChange={(event) => {
            onTriageChange(event.target.value as TriageFilter);
          }}
          className="h-9 rounded-full border border-outline bg-surface-container px-md text-label-sm text-on-surface"
        >
          {triageFilters.map((choice) => (
            <option key={choice.value} value={choice.value}>
              State: {choice.label}
            </option>
          ))}
        </select>
      </div>
    </section>
  );
}
