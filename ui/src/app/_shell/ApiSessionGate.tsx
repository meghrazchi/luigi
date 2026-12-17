"use client";

import { useState, type ReactNode } from "react";

import { TokenEntry } from "@/components/token-entry/TokenEntry";
import { useApiSession } from "@/data/api-session/ApiSessionProvider";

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
    <TokenEntry
      onConnect={connect}
      checking={checking}
      error={error}
      wasRejected={session.status === "rejected"}
    />
  );
}
