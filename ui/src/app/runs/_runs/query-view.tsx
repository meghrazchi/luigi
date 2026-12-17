"use client";

import type { UseQueryResult } from "@tanstack/react-query";
import type { ReactNode } from "react";

import type { ApiError } from "@/data/api-client/api-client";
import { Skeleton } from "@/design-system/skeleton/Skeleton";
import { ErrorState, NoPermissionState } from "@/design-system/state-block/StateBlock";

/** What, why and how to fix, for an API error (design brief 2.8). Never target content. */
export function describeApiError(error: ApiError): { reason: string; fix: string } {
  const hint = error.hint;
  if (hint !== undefined) {
    return { reason: error.message, fix: hint };
  }
  if (error.status === 0) {
    return { reason: error.message, fix: "Start `luigi serve` again, then try again." };
  }
  return { reason: error.message, fix: "Try again; if it keeps failing, run `luigi doctor`." };
}

/** Props of {@link QueryView}. */
export interface QueryViewProps<Data> {
  query: UseQueryResult<Data, ApiError>;
  /** What is loading, for screen readers, such as "Loading the runs". */
  loadingLabel: string;
  /** The skeleton's shape, such as `h-64`. */
  loadingClassName?: string;
  /** What failed, such as "The runs could not be read". */
  errorTitle: string;
  /** What a 403 means here, such as "see full transcripts" (ADR-0027). */
  forbiddenCapability?: { role: string; capability: string };
  children: (data: Data) => ReactNode;
}

/**
 * The standard states of one API read (design brief 2.8): a skeleton while loading, an error in
 * place with "Try again", the missing role on 403, and the data otherwise.
 */
export function QueryView<Data>({
  query,
  loadingLabel,
  loadingClassName = "h-40",
  errorTitle,
  forbiddenCapability,
  children,
}: QueryViewProps<Data>) {
  if (query.error !== null) {
    if (query.error.status === 403 && forbiddenCapability !== undefined) {
      return (
        <NoPermissionState
          requiredRole={forbiddenCapability.role}
          capability={forbiddenCapability.capability}
        />
      );
    }
    const { reason, fix } = describeApiError(query.error);
    return (
      <ErrorState
        title={errorTitle}
        reason={reason}
        fix={fix}
        onRetry={() => {
          void query.refetch();
        }}
      />
    );
  }
  if (query.data === undefined) {
    return <Skeleton label={loadingLabel} className={loadingClassName} />;
  }
  return <>{children(query.data)}</>;
}
