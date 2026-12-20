import { joinClassNames } from "@/design-system/class-names/class-names";
import { Icon } from "@/design-system/icon/Icon";

/** Where a setup step is (design brief 4.1: done, current, to do, skipped). */
export type SetupStepStatus = "done" | "current" | "todo" | "skipped";

/** One step of the list. */
export interface SetupStep {
  id: string;
  /** Such as "1. Welcome and terms". */
  label: string;
  status: SetupStepStatus;
}

/** Props of {@link SetupStepList}. */
export interface SetupStepListProps {
  steps: SetupStep[];
  /** Opens a step; only done and skipped steps can be opened again. */
  onSelect: (stepId: string) => void;
}

const statusText: Record<SetupStepStatus, string> = {
  done: "Done",
  current: "Current",
  todo: "To do",
  skipped: "Skipped",
};

/** The step list of `luigi_setup_wizard`, with each step's status in text and icon. */
export function SetupStepList({ steps, onSelect }: SetupStepListProps) {
  return (
    <nav aria-label="Setup steps">
      <ol className="flex flex-col gap-xs">
        {steps.map((step) => {
          const canOpen = step.status === "done" || step.status === "skipped";
          const content = (
            <>
              <span className="text-label-lg">{step.label}</span>
              {step.status === "done" ? (
                <span className="inline-flex items-center gap-xs text-label-sm">
                  <Icon name="check_circle" className="text-label-lg" />
                  <span className="sr-only">{statusText.done}</span>
                </span>
              ) : (
                step.status !== "todo" && (
                  <span className="text-label-sm text-on-surface-variant">
                    {statusText[step.status]}
                  </span>
                )
              )}
            </>
          );
          const className = joinClassNames(
            "flex w-full items-center justify-between rounded px-md py-sm text-left",
            step.status === "done" && "text-telemetry-blue hover:bg-surface-container-high",
            step.status === "current" &&
              "border border-outline bg-surface-container-high font-medium text-on-surface",
            (step.status === "todo" || step.status === "skipped") && "text-on-surface-variant",
            step.status === "skipped" && "hover:bg-surface-container-high",
          );
          return (
            <li key={step.id}>
              {canOpen ? (
                <button
                  type="button"
                  className={className}
                  onClick={() => {
                    onSelect(step.id);
                  }}
                >
                  {content}
                </button>
              ) : (
                <div
                  className={className}
                  aria-current={step.status === "current" ? "step" : undefined}
                >
                  {content}
                </div>
              )}
            </li>
          );
        })}
      </ol>
    </nav>
  );
}
