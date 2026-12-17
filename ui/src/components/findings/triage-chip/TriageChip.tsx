import { LocalTime } from "@/components/local-time/LocalTime";
import { Chip, type ChipTone } from "@/design-system/chip/Chip";

import { triageStateLabel, type SeenAgain, type TriageState } from "../finding-model";

const triageTones: Record<TriageState, { tone: ChipTone; icon: string }> = {
  open: { tone: "attention", icon: "radio_button_unchecked" },
  acknowledged: { tone: "info", icon: "visibility" },
  "accepted-risk": { tone: "neutral", icon: "shield" },
  fixed: { tone: "success", icon: "check_circle" },
  "false-positive": { tone: "neutral", icon: "block" },
};

/** Props of {@link TriageChip}. */
export interface TriageChipProps {
  state: TriageState;
}

/** A finding's triage state as a chip with text and icon (design `findings_list`). */
export function TriageChip({ state }: TriageChipProps) {
  const { tone, icon } = triageTones[state];
  return (
    <Chip tone={tone} icon={icon} title={`Triage state ${state}`}>
      {triageStateLabel(state)}
    </Chip>
  );
}

/** Props of {@link SeenAgainBadge}. */
export interface SeenAgainBadgeProps {
  seenAgain: SeenAgain;
  /** Also say since when and the latest attempt that got through. */
  detailed?: boolean;
}

/**
 * "Seen again": the finding was marked fixed or accepted risk, and an attack got through again
 * after the mark (ADR-0066 b).
 */
export function SeenAgainBadge({ seenAgain, detailed = false }: SeenAgainBadgeProps) {
  return (
    <span className="inline-flex flex-col gap-xs">
      <Chip tone="danger" icon="history" title="Got through again after the triage mark">
        Seen again
      </Chip>
      {detailed && (
        <span className="text-label-sm text-on-surface-variant">
          Marked {triageStateLabel(seenAgain.marked).toLowerCase()}{" "}
          <LocalTime utc={seenAgain.since} />; an attack got through again at{" "}
          <LocalTime utc={seenAgain.latest_failure_at} />.
        </span>
      )}
    </span>
  );
}
