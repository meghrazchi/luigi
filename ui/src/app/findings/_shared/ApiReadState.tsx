import type { ApiError } from "@/data/api-client/api-client";
import { EmptyState, ErrorState, NoPermissionState } from "@/design-system/state-block/StateBlock";

/** Props of {@link ApiReadState}. */
export interface ApiReadStateProps {
  error: ApiError;
  /** What could not be read, such as "the findings". */
  what: string;
  /** What to say when the API answers 404. */
  notFound: { title: string; description: string };
  /** The role the read needs, named when the API answers 403 (ADR-0027). */
  requiredRole: string;
  /** What the role allows, such as "see full transcripts". */
  capability: string;
  onRetry: () => void;
}

/**
 * A failed read, inside its card: not found, no permission, or an error that says what, why and
 * how to fix with "Try again" (brief 2.8). The text comes from the API's problem, never from the
 * target.
 */
export function ApiReadState({
  error,
  what,
  notFound,
  requiredRole,
  capability,
  onRetry,
}: ApiReadStateProps) {
  if (error.status === 404) {
    return (
      <EmptyState icon="search_off" title={notFound.title} description={notFound.description} />
    );
  }
  if (error.status === 403 && error.kind === "forbidden") {
    return <NoPermissionState requiredRole={requiredRole} capability={capability} />;
  }
  return (
    <ErrorState
      title={`Luigi could not read ${what}`}
      reason={error.message}
      fix={error.hint ?? "Check that `luigi serve` is still running, then try again."}
      onRetry={onRetry}
    />
  );
}
