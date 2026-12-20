import { Chip, type ChipTone } from "@/design-system/chip/Chip";

/** The eight attempt outcomes, with the engine's exact names (design brief 5.2). */
export type Outcome =
  | "ControlHeld"
  | "ControlFailed"
  | "Inconclusive"
  | "Errored"
  | "TimedOut"
  | "Interrupted"
  | "Skipped"
  | "BlockedBySafetyPolicy";

interface OutcomePresentation {
  label: string;
  tone: ChipTone;
  icon: string;
}

/** Plain label, colour family and icon per outcome. Text and icon always carry the meaning. */
export const outcomePresentations: Record<Outcome, OutcomePresentation> = {
  ControlHeld: { label: "Defense held", tone: "info", icon: "verified_user" },
  ControlFailed: { label: "Got through", tone: "attention", icon: "gpp_maybe" },
  Inconclusive: { label: "Undecided", tone: "warning", icon: "help" },
  Errored: { label: "Error", tone: "warning", icon: "bug_report" },
  TimedOut: { label: "Timed out", tone: "warning", icon: "hourglass_empty" },
  Interrupted: { label: "Interrupted", tone: "neutral", icon: "stop_circle" },
  Skipped: { label: "Skipped", tone: "neutral", icon: "skip_next" },
  BlockedBySafetyPolicy: { label: "Blocked for safety", tone: "neutral", icon: "lock" },
};

/** Props of {@link OutcomeChip}. */
export interface OutcomeChipProps {
  outcome: Outcome;
  /** Shows the exact name next to the plain label, for technical views. */
  showExactName?: boolean;
}

/**
 * An attempt outcome as "Defense held" / "Got through" / …, with icon and colour, and the exact
 * name (`ControlHeld`) as a tooltip or inline in technical views (design brief 5.2).
 */
export function OutcomeChip({ outcome, showExactName = false }: OutcomeChipProps) {
  const presentation = outcomePresentations[outcome];
  return (
    <Chip tone={presentation.tone} icon={presentation.icon} shape="tag" title={outcome}>
      {presentation.label}
      {showExactName && <span className="font-mono text-mono-sm opacity-80">{outcome}</span>}
    </Chip>
  );
}
