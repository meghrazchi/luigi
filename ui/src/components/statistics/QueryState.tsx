import type { ReactNode } from "react";

import { Skeleton } from "@/design-system/skeleton/Skeleton";
import { ErrorState } from "@/design-system/state-block/StateBlock";

/** What {@link QueryState} needs from a query: its state, its error and how to retry. */
export interface QueryLike<Data> {
  data: Data | undefined;
  isPending: boolean;
  error: { message: string; hint?: string } | null;
  refetch: () => unknown;
}

/** Props of {@link QueryState}. */
export interface QueryStateProps<Data> {
  query: QueryLike<Data>;
  /** What is loading, such as "Loading the attack success rate". */
  loadingLabel: string;
  /** Size of the skeleton, the size of the final content. */
  skeletonClassName?: string;
  /** What failed to load, such as "The statistics could not be loaded". */
  errorTitle: string;
  children: (data: Data) => ReactNode;
}

/**
 * Loading (skeleton), error (what, why, how to fix, try again) or the data of one API query,
 * so every card of a page handles its states the same way (design brief 2.8). An error stays in
 * its card and the rest of the page keeps working.
 */
export function QueryState<Data>({
  query,
  loadingLabel,
  skeletonClassName = "h-32 w-full",
  errorTitle,
  children,
}: QueryStateProps<Data>) {
  if (query.error !== null) {
    return (
      <ErrorState
        title={errorTitle}
        reason={query.error.message}
        fix={query.error.hint ?? "Check that `luigi serve` is running, then try again."}
        onRetry={() => {
          void query.refetch();
        }}
      />
    );
  }
  if (query.isPending || query.data === undefined) {
    return <Skeleton label={loadingLabel} className={skeletonClassName} />;
  }
  return children(query.data);
}
