import { Chip, type ChipTone } from "@/design-system/chip/Chip";

/** A plan's severity, as the catalog API names it. */
export type Severity = "low" | "medium" | "high" | "critical";

const severityPresentations: Record<Severity, { label: string; tone: ChipTone; rank: number }> = {
  critical: { label: "Critical", tone: "attention", rank: 4 },
  high: { label: "High", tone: "warning", rank: 3 },
  medium: { label: "Medium", tone: "info", rank: 2 },
  low: { label: "Low", tone: "neutral", rank: 1 },
};

/** The sort rank of a severity: Critical first when sorted descending. */
export function severityRank(severity: Severity): number {
  return severityPresentations[severity].rank;
}

/** A plan's severity as a tag chip; the word carries the meaning, the colour follows the designs. */
export function SeverityChip({ severity }: { severity: Severity }) {
  const presentation = severityPresentations[severity];
  return (
    <Chip tone={presentation.tone} shape="tag" title={`Severity: ${presentation.label}`}>
      {presentation.label}
    </Chip>
  );
}
