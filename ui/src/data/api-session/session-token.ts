/**
 * The API token of `luigi serve` for this browser session (ADR-0065): kept in `sessionStorage`
 * only, so closing the tab forgets it. Never `localStorage`, never a URL, never logged.
 */

/** The `sessionStorage` key of the token. */
export const sessionTokenKey = "luigi.api-token";

type Listener = () => void;
const listeners = new Set<Listener>();

function storage(): Storage | undefined {
  try {
    return globalThis.sessionStorage;
  } catch {
    // Storage can be blocked by browser settings; the token then lives for this page only.
    return undefined;
  }
}

/** The token kept in memory when session storage is not available. */
let memoryToken: string | null = null;

function notify(): void {
  listeners.forEach((listener) => {
    listener();
  });
}

/** The session's token, or `null` when the person has not entered one. */
export function readSessionToken(): string | null {
  const sessionStorage = storage();
  return sessionStorage === undefined ? memoryToken : sessionStorage.getItem(sessionTokenKey);
}

/** Keeps a token for this browser session. Surrounding whitespace from copying is removed. */
export function storeSessionToken(token: string): void {
  const trimmed = token.trim();
  const sessionStorage = storage();
  if (sessionStorage === undefined) {
    memoryToken = trimmed;
  } else {
    sessionStorage.setItem(sessionTokenKey, trimmed);
  }
  notify();
}

/** Forgets the token, after a 401 or when the person disconnects. */
export function clearSessionToken(): void {
  memoryToken = null;
  storage()?.removeItem(sessionTokenKey);
  notify();
}

/** Calls `listener` whenever the token changes; returns the unsubscribe function. */
export function subscribeSessionToken(listener: Listener): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}
