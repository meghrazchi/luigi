"use client";

import { useQueryClient } from "@tanstack/react-query";
import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  useState,
  useSyncExternalStore,
  type ReactNode,
} from "react";

import { ApiError, createApiClient, type ApiClient } from "../api-client/api-client";
import {
  clearSessionToken,
  readSessionToken,
  storeSessionToken,
  subscribeSessionToken,
} from "./session-token";

/**
 * Whether the UI can call the API: `unknown` before the browser has read session storage (the
 * static export's prerender), `missing` until the person enters the token, `rejected` after the
 * API refused it (401), `ready` with a token.
 */
export type ApiSessionStatus = "unknown" | "missing" | "rejected" | "ready";

/** The answer of {@link ApiSession.connect}. */
export type ConnectResult =
  | { accepted: true }
  | {
      accepted: false;
      /** `rejected`: wrong token; `unreachable`: no answer; `failed`: any other problem. */
      reason: "rejected" | "unreachable" | "failed";
      /** What went wrong and what to do, from the API's problem when it sent one. */
      message: string;
    };

/** The API session of this browser tab. */
export interface ApiSession {
  status: ApiSessionStatus;
  /** The typed client; its calls send the session's token. */
  client: ApiClient;
  /** Checks a token with `GET /session` and keeps it for this browser session when accepted. */
  connect: (token: string) => Promise<ConnectResult>;
  /** Forgets the token, as after a 401. */
  disconnect: () => void;
  /** Forgets the token and marks it rejected; called by the client and streams on a 401. */
  handleUnauthorized: () => void;
  /** Passed to the client and streams; tests inject a fake. */
  fetchImplementation: typeof fetch | undefined;
}

const ApiSessionContext = createContext<ApiSession | null>(null);

const serverSnapshot = (): undefined => undefined;

/** Props of {@link ApiSessionProvider}. */
export interface ApiSessionProviderProps {
  children: ReactNode;
  /** Injected for tests and stories; defaults to the browser's `fetch`. */
  fetchImplementation?: typeof fetch;
}

function connectFailure(error: unknown): ConnectResult {
  if (!(error instanceof ApiError)) {
    return { accepted: false, reason: "failed", message: "The token could not be checked." };
  }
  if (error.status === 401) {
    return {
      accepted: false,
      reason: "rejected",
      message:
        "Luigi did not accept this token. Copy it again from the token file; `luigi serve` writes a new one at every start.",
    };
  }
  const message = error.hint === undefined ? error.message : `${error.message}. ${error.hint}.`;
  return { accepted: false, reason: error.status === 0 ? "unreachable" : "failed", message };
}

/**
 * Holds the API token of this browser session (ADR-0065) and the typed client that sends it.
 * The token lives in `sessionStorage` only; a 401 forgets it so the UI asks again.
 */
export function ApiSessionProvider({ children, fetchImplementation }: ApiSessionProviderProps) {
  const queryClient = useQueryClient();
  const token = useSyncExternalStore(subscribeSessionToken, readSessionToken, serverSnapshot);
  const [wasRejected, setWasRejected] = useState(false);

  const handleUnauthorized = useCallback(() => {
    if (readSessionToken() !== null) {
      setWasRejected(true);
    }
    clearSessionToken();
    queryClient.clear();
  }, [queryClient]);

  const client = useMemo(
    () =>
      createApiClient({
        getToken: readSessionToken,
        onUnauthorized: handleUnauthorized,
        fetchImplementation,
      }),
    [handleUnauthorized, fetchImplementation],
  );

  const connect = useCallback(
    async (candidate: string): Promise<ConnectResult> => {
      const trimmed = candidate.trim();
      const checkingClient = createApiClient({ getToken: () => trimmed, fetchImplementation });
      try {
        await checkingClient.get("/session");
      } catch (error) {
        return connectFailure(error);
      }
      setWasRejected(false);
      storeSessionToken(trimmed);
      return { accepted: true };
    },
    [fetchImplementation],
  );

  const disconnect = useCallback(() => {
    setWasRejected(false);
    clearSessionToken();
    queryClient.clear();
  }, [queryClient]);

  let status: ApiSessionStatus = "ready";
  if (token === undefined) {
    status = "unknown";
  } else if (token === null) {
    status = wasRejected ? "rejected" : "missing";
  }

  const session = useMemo<ApiSession>(
    () => ({ status, client, connect, disconnect, handleUnauthorized, fetchImplementation }),
    [status, client, connect, disconnect, handleUnauthorized, fetchImplementation],
  );
  return <ApiSessionContext.Provider value={session}>{children}</ApiSessionContext.Provider>;
}

/** The API session; throws outside {@link ApiSessionProvider}. */
export function useApiSession(): ApiSession {
  const session = useContext(ApiSessionContext);
  if (session === null) {
    throw new Error("useApiSession needs an ApiSessionProvider above it.");
  }
  return session;
}
