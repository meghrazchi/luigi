"use client";

import { useSyncExternalStore } from "react";

/**
 * The person's display time zone (ADR-0043, design brief 4.25): an IANA name kept in this
 * browser's `localStorage`. It is a display preference, not a secret. Without one, times use the
 * browser's zone. Times stay UTC in the API; only their display changes.
 */

/** The `localStorage` key of the preference. */
export const timeZonePreferenceKey = "luigi.time-zone";

type Listener = () => void;
const listeners = new Set<Listener>();

function storage(): Storage | undefined {
  try {
    return globalThis.localStorage;
  } catch {
    // Storage can be blocked by browser settings; the preference then lasts for this page only.
    return undefined;
  }
}

let memoryPreference: string | null = null;

/** Whether `zone` is an IANA time zone this browser knows, such as `Europe/Berlin`. */
export function isValidTimeZone(zone: string): boolean {
  if (zone.trim() === "") {
    return false;
  }
  try {
    new Intl.DateTimeFormat("en-GB", { timeZone: zone });
    return true;
  } catch {
    return false;
  }
}

/** The stored zone, or `null` to follow the browser. An invalid stored value counts as none. */
export function readTimeZonePreference(): string | null {
  const localStorage = storage();
  const stored =
    localStorage === undefined ? memoryPreference : localStorage.getItem(timeZonePreferenceKey);
  return stored !== null && isValidTimeZone(stored) ? stored : null;
}

/** Stores a zone, or forgets it with `null` so times follow the browser again. */
export function storeTimeZonePreference(zone: string | null): void {
  const localStorage = storage();
  if (zone === null) {
    memoryPreference = null;
    localStorage?.removeItem(timeZonePreferenceKey);
  } else if (localStorage === undefined) {
    memoryPreference = zone;
  } else {
    localStorage.setItem(timeZonePreferenceKey, zone);
  }
  listeners.forEach((listener) => {
    listener();
  });
}

function subscribe(listener: Listener): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

const serverSnapshot = (): null => null;

/** The stored zone, or `null`; re-renders when it changes. `null` while prerendering. */
export function useTimeZonePreference(): string | null {
  return useSyncExternalStore(subscribe, readTimeZonePreference, serverSnapshot);
}

/** The browser's own IANA zone, such as `Europe/Berlin`. */
export function browserTimeZone(): string {
  return Intl.DateTimeFormat().resolvedOptions().timeZone;
}
