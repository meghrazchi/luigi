"use client";

import { lazy, Suspense, useState, type ReactNode } from "react";

import { useApiSession } from "@/data/api-session/ApiSessionProvider";

// The token screen shows once per browser tab, so it loads only when needed (ADR-0064 budget).
const TokenEntry = lazy(() =>
  import("@/components/token-entry/TokenEntry").then((module) => ({ default: module.TokenEntry })),
);

/**
 * Shows the page only once this browser session has an API token (ADR-0065); until then, and
 * after the API refused the token, it asks for it. Before the browser has read session storage
 * (the static prerender) it shows nothing, so a stored token never flashes the token screen.
 */
export function ApiSessionGate({ children }: { children: ReactNode }) {
  const session = useApiSession();
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);

  if (session.status === "unknown") {
    return null;
  }
  if (session.status === "ready") {
    return children;
  }
  const connect = (token: string) => {
    setChecking(true);
    setError(undefined);
    void session.connect(token).then((result) => {
      setChecking(false);
      setError(result.accepted ? undefined : result.message);
    });
  };
  return (
    <Suspense fallback={null}>
      <TokenEntry
        onConnect={connect}
        checking={checking}
        error={error}
        wasRejected={session.status === "rejected"}
      />
    </Suspense>
  );
}
