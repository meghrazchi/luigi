"use client";

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";

/** The defaults for server data: fresh for 30 s, one retry, no refetch on window focus. */
export function createLuigiQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: { staleTime: 30_000, retry: 1, refetchOnWindowFocus: false },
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
