import type { ApiError } from "@/data/api-client/api-client";
import { ErrorState, type StateBlockPlacement } from "@/design-system/state-block/StateBlock";

/** Props of {@link ProblemState}. */
export interface ProblemStateProps {
  /** What failed, such as "The catalog could not be read". */
  title: string;
  error: ApiError;
  onRetry?: () => void;
  placement?: StateBlockPlacement;
}

/** An API failure with the problem's detail and hint (RFC 9457, ADR-0065). */
export function ProblemState({ title, error, onRetry, placement }: ProblemStateProps) {
  return (
    <ErrorState
      title={title}
      reason={error.message}
      fix={error.hint ?? "Check that luigi serve is still running, then try again."}
      onRetry={onRetry}
      placement={placement}
    />
  );
}

/** Whether the API refused a live route because `[api] allow_live` is off. */
export function isLiveRefused(error: ApiError | null): boolean {
  return error?.kind === "live-refused";
}
