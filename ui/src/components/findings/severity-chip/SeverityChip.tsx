import { Chip, type ChipTone } from "@/design-system/chip/Chip";

import { severityLabel, type Severity } from "../finding-model";

const severityTones: Record<Severity, { tone: ChipTone; icon: string }> = {
  critical: { tone: "danger", icon: "priority_high" },
  high: { tone: "attention", icon: "warning" },
  medium: { tone: "neutral", icon: "error_outline" },
  low: { tone: "neutral", icon: "low_priority" },
};

/** Props of {@link SeverityChip}. */
export interface SeverityChipProps {
  severity: Severity;
}

/** A plan's severity as a tag with text, icon and colour (design `findings_list`). */
export function SeverityChip({ severity }: SeverityChipProps) {
  const { tone, icon } = severityTones[severity];
  return (
    <Chip tone={tone} icon={icon} shape="tag" title={`Severity ${severity}`}>
      {severityLabel(severity)}
    </Chip>
  );
}
