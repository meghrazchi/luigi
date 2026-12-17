import type { ApiSchema } from "@/data/api-client/api-client";
import { Chip, type ChipTone } from "@/design-system/chip/Chip";

/** A run's status, as the API and the CLI name it. */
export type RunStatus = ApiSchema<"RunStatus">;

const statusPresentations: Record<RunStatus, { label: string; tone: ChipTone; icon: string }> = {
  running: { label: "Running", tone: "info", icon: "progress_activity" },
  completed: { label: "Completed", tone: "neutral", icon: "check_circle" },
  aborted: { label: "Aborted", tone: "warning", icon: "cancel" },
  interrupted: { label: "Interrupted", tone: "warning", icon: "pause_circle" },
};

/** A run's status as a chip with text and icon, never colour alone (design brief 2.2). */
export function RunStatusChip({ status }: { status: RunStatus }) {
  const presentation = statusPresentations[status];
  return (
    <Chip tone={presentation.tone} icon={presentation.icon} title={status}>
      {presentation.label}
    </Chip>
  );
}

/** The quiet mode badge: `LIVE` in danger tone for live runs, "Sandbox" otherwise (brief 2.7). */
export function ModeBadge({ mode }: { mode: ApiSchema<"ExecutionMode"> }) {
  return mode === "live" ? (
    <Chip tone="danger" icon="sensors" shape="tag">
      LIVE
    </Chip>
  ) : (
    <Chip tone="neutral" shape="tag">
      Sandbox
    </Chip>
  );
}
