"use client";

import { ApiUnreachableState } from "@/components/empty-safety-states/EmptySafetyStates";
import type { ApiError } from "@/data/api-client/api-client";
import { ErrorState, NoPermissionState } from "@/design-system/state-block/StateBlock";

/** Props of {@link QueryProblem}. */
export interface QueryProblemProps {
  /** What could not be read, such as "The audit log". */
  subject: string;
  error: ApiError;
  onRetry: () => void;
  /** The role the call needs, named when the API answers 403 (ADR-0027). */
  requiredRole?: string;
  /** What the role allows, such as "read the audit log". */
  capability?: string;
}

/**
 * A failed read of the settings, help and setup pages, in the brief's words (2.8, 4.29): the
 * server is not answering, the role is missing, or the API's own problem with its hint.
 */
export function QueryProblem({
  subject,
  error,
  onRetry,
  requiredRole = "viewer",
  capability = "see this",
}: QueryProblemProps) {
  if (error.status === 0) {
    return <ApiUnreachableState onRetry={onRetry} />;
  }
  if (error.status === 403) {
    return <NoPermissionState requiredRole={requiredRole} capability={capability} />;
  }
  return (
    <ErrorState
      title={`${subject} could not be read`}
      reason={error.message}
      fix={error.hint ?? "try again in a moment."}
      onRetry={onRetry}
    />
  );
}
