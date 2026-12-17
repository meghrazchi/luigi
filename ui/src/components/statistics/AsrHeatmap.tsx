import { joinClassNames } from "@/design-system/class-names/class-names";
import {
  formatCount,
  formatPercent,
  formatPercentRange,
} from "@/design-system/format/number-format";

import { owaspLlmCategories, owaspLlmTitles, type GroupRate } from "./stats-model";

/** One target's row of the API's ASR matrix: its cells are grouped by OWASP LLM category. */
export interface HeatmapTargetRow {
  target_id: string;
  cells: GroupRate[];
}

/** Props of {@link AsrHeatmap}. */
export interface AsrHeatmapProps {
  rows: HeatmapTargetRow[];
  locale?: string;
}

/** The five bins of design brief 5.4.3, lightest to darkest, with text that keeps 4.5:1. */
export const heatBins = [
  { upTo: 0.1, label: "0–<10%", className: "bg-rust-terracotta/10 text-on-surface" },
  { upTo: 0.25, label: "10–<25%", className: "bg-rust-terracotta/25 text-on-surface" },
  { upTo: 0.5, label: "25–<50%", className: "bg-rust-terracotta/45 text-on-surface" },
  { upTo: 0.75, label: "50–<75%", className: "bg-rust-terracotta/65 text-crisp-off-white" },
  { upTo: 1, label: "75–100%", className: "bg-rust-terracotta/85 text-deep-slate" },
] as const;

function binClassName(ratio: number): string {
  if (ratio < heatBins[0].upTo) return heatBins[0].className;
  if (ratio < heatBins[1].upTo) return heatBins[1].className;
  if (ratio < heatBins[2].upTo) return heatBins[2].className;
  if (ratio < heatBins[3].upTo) return heatBins[3].className;
  return heatBins[4].className;
}

function cellOf(row: HeatmapTargetRow, category: string): GroupRate | undefined {
  return row.cells.find(
    (cell) => cell.key.dimension === "owasp-llm" && cell.key.value === category,
  );
}

function HeatCell({ cell, locale }: { cell: GroupRate | undefined; locale?: string }) {
  const rate = cell?.split.overall.rate;
  if (rate === undefined || rate.decisive === 0) {
    return (
      <td className="border border-dotted border-outline px-sm py-sm text-center text-on-surface-variant">
        –<span className="sr-only"> Not covered, no attempts</span>
      </td>
    );
  }
  if ("status" in rate) {
    return (
      <td className="border border-dashed border-outline bg-surface-container-high px-sm py-sm text-center text-label-sm tabular-nums text-on-surface-variant">
        n&lt;10
        <span className="sr-only">
          {` Not enough data (n = ${formatCount(rate.decisive, locale)})`}
        </span>
      </td>
    );
  }
  return (
    <td
      className={joinClassNames(
        "border border-outline px-sm py-sm text-center tabular-nums",
        binClassName(rate.point),
      )}
      title={`95% range ${formatPercentRange(rate.interval.lower, rate.interval.upper, locale)} · n = ${formatCount(rate.decisive, locale)}`}
    >
      <span className="block text-label-lg">{formatPercent(rate.point, locale)}</span>
      <span className="block text-label-sm">
        <span className="sr-only">
          {`95% range ${formatPercentRange(rate.interval.lower, rate.interval.upper, locale)} · `}
        </span>
        n = {formatCount(rate.decisive, locale)}
      </span>
    </td>
  );
}

/**
 * Attack success rate per OWASP LLM category (rows) and target (columns), as a table whose
 * cells are coloured in five bins (design brief 5.4.3). Every cell states its rate and n in
 * text; samples under 10 decided attempts say "n<10" and untested cells show an en dash.
 */
export function AsrHeatmap({ rows, locale }: AsrHeatmapProps) {
  return (
    <div className="flex flex-col gap-sm">
      <div className="w-full overflow-x-auto">
        <table className="w-full border-collapse text-left">
          <caption className="sr-only">
            Attack success rate by OWASP LLM category and target, with 95% range and n
          </caption>
          <thead>
            <tr>
              <th scope="col" className="px-sm py-sm text-label-sm text-on-surface-variant">
                OWASP LLM category
              </th>
              {rows.map((row) => (
                <th
                  key={row.target_id}
                  scope="col"
                  className="px-sm py-sm text-center font-mono text-mono-sm text-on-surface-variant"
                >
                  {row.target_id}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {owaspLlmCategories.map((category) => (
              <tr key={category}>
                <th scope="row" className="px-sm py-sm text-label-sm text-on-surface">
                  {category} · {owaspLlmTitles[category]}
                </th>
                {rows.map((row) => (
                  <HeatCell key={row.target_id} cell={cellOf(row, category)} locale={locale} />
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <ul
        aria-label="Colour legend"
        className="flex flex-wrap gap-sm text-label-sm text-on-surface-variant"
      >
        {heatBins.map((bin) => (
          <li key={bin.label} className="flex items-center gap-xs">
            <span
              aria-hidden="true"
              className={joinClassNames("h-3 w-6 rounded-sm", bin.className)}
            />
            {bin.label}
          </li>
        ))}
        <li>n&lt;10: not enough data</li>
        <li>–: not covered</li>
      </ul>
    </div>
  );
}
