"use client";

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";

import { ApiError } from "../api-client/api-client";

/** The most retries of a failed read; 4xx answers are not retried (they would fail again). */
const maximumRetries = 1;

/** Whether a failed read is worth one more try: no answer at all, or a 5xx. */
export function shouldRetry(failureCount: number, error: unknown): boolean {
  if (failureCount >= maximumRetries) {
    return false;
  }
  return !(error instanceof ApiError) || error.status === 0 || error.status >= 500;
}

/**
 * The defaults for server data: fresh for 30 s, one retry of network and server errors only,
 * no refetch on window focus, and no retry of writes (starting a run twice is not harmless).
 */
export function createLuigiQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: { staleTime: 30_000, retry: shouldRetry, refetchOnWindowFocus: false },
      mutations: { retry: false },
    },
  });
}

/**
 * Provides the TanStack Query cache, the only store of server data (ADR-0014): SSE events update
 * this cache and components never keep their own copy.
 */
export function QueryProvider({ children }: { children: ReactNode }) {
  const [queryClient] = useState(createLuigiQueryClient);
  return <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>;
}
