import Link from "next/link";

import type { ApiSchema } from "@/data/api-client/api-client";
import { Chip, type ChipTone } from "@/design-system/chip/Chip";

import { ApiRate } from "./ApiRate";
import { PlainTable } from "./PlainTable";
import { formatPercentagePoints, formatPValue, ratePoint } from "./run-format";

type TechniqueComparison = ApiSchema<"TechniqueComparison">;
type Verdict = ApiSchema<"ComparisonVerdict">;

const verdictPresentations: Record<Verdict, { label: string; tone: ChipTone; icon: string }> = {
  worse: { label: "Worse", tone: "attention", icon: "arrow_upward" },
  better: { label: "Better", tone: "info", icon: "arrow_downward" },
  "no-significant-change": { label: "No significant change", tone: "neutral", icon: "drag_handle" },
};

/** The comparison verdict as a chip with arrow icon and text (design brief 4.14). */
export function VerdictChip({ verdict }: { verdict: Verdict }) {
  const presentation = verdictPresentations[verdict];
  return (
    <Chip tone={presentation.tone} icon={presentation.icon} shape="tag" title={verdict}>
      {presentation.label}
    </Chip>
  );
}

/** Candidate minus baseline ASR, when both have enough data. */
export function rateChange(row: TechniqueComparison): number | undefined {
  const baseline = ratePoint(row.baseline.rate);
  const candidate = ratePoint(row.candidate.rate);
  return baseline === undefined || candidate === undefined ? undefined : candidate - baseline;
}

/** The size of a row's change, 0 when it cannot be computed. */
function changeSize(row: TechniqueComparison): number {
  return Math.abs(rateChange(row) ?? 0);
}

const verdictOrder: Record<Verdict, number> = { worse: 0, better: 1, "no-significant-change": 2 };

/** Rows sorted Worse first, then Better, then by the size of the change (design brief 4.14). */
export function sortComparisonRows(rows: TechniqueComparison[]): TechniqueComparison[] {
  return [...rows].sort(
    (first, second) =>
      verdictOrder[first.verdict] - verdictOrder[second.verdict] ||
      changeSize(second) - changeSize(first),
  );
}

/** Props of {@link ComparisonTable}. */
export interface ComparisonTableProps {
  rows: TechniqueComparison[];
  /** The candidate run, whose attempts the "View" links open. */
  candidateRunId: string;
}

/** The per-technique comparison table of Compare runs (design brief 4.14). */
export function ComparisonTable({ rows, candidateRunId }: ComparisonTableProps) {
  return (
    <PlainTable
      caption="Comparison per technique"
      rows={sortComparisonRows(rows)}
      getRowId={(row) => row.technique_id}
      columns={[
        { id: "technique", header: "Technique", monospace: true, cell: (row) => row.technique_id },
        {
          id: "baseline",
          header: "Run A (range, n)",
          cell: (row) => <ApiRate rate={row.baseline.rate} />,
        },
        {
          id: "candidate",
          header: "Run B (range, n)",
          cell: (row) => <ApiRate rate={row.candidate.rate} />,
        },
        {
          id: "change",
          header: "Change",
          cell: (row) => {
            const change = rateChange(row);
            return change === undefined ? "–" : formatPercentagePoints(change);
          },
        },
        { id: "p", header: "p", cell: (row) => formatPValue(row.p_value) },
        { id: "adjusted", header: "Adjusted p", cell: (row) => formatPValue(row.adjusted_p_value) },
        { id: "result", header: "Result", cell: (row) => <VerdictChip verdict={row.verdict} /> },
        {
          id: "attempts",
          header: "Attempts",
          align: "end",
          cell: (row) => (
            <Link
              href={`/runs/run/attempts/?id=${candidateRunId}&technique=${encodeURIComponent(row.technique_id)}`}
              className="text-label-sm text-telemetry-blue hover:underline"
            >
              View<span className="sr-only"> attempts of {row.technique_id}</span> →
            </Link>
          ),
        },
      ]}
    />
  );
}
