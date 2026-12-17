"use client";

import { useApiQuery } from "@/data/api-session/ApiSessionProvider";

/**
 * Whether the session holds `role` (ADR-0027): the UI hides what a role cannot use and the server
 * enforces it. `undefined` while the session is read.
 */
export function useHasRole(role: string): boolean | undefined {
  const session = useApiQuery("/session");
  return session.data === undefined ? undefined : session.data.roles.includes(role);
}
