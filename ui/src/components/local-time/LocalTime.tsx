"use client";

import { useSyncExternalStore } from "react";

import { formatLocalTime, formatUtcIso, parseUtcTimestamp } from "./time-format";

/** Props of {@link LocalTime}. */
export interface LocalTimeProps {
  /** ISO 8601 UTC timestamp from the API, such as `2026-12-15T10:00:53Z`. */
  utc: string;
  /** IANA zone from the user's profile; defaults to the browser's zone (ADR-0043). */
  timeZone?: string;
  locale?: string;
}

function subscribeToNothing(): () => void {
  return () => undefined;
}

/**
 * A timestamp shown in the user's time zone with its abbreviation, and exact UTC on hover
 * (ADR-0043). The static build has no user zone, so it renders UTC until the page runs in the
 * browser, which keeps the prerendered HTML and the first client render identical.
 */
export function LocalTime({ utc, timeZone, locale }: LocalTimeProps) {
  const inBrowser = useSyncExternalStore(
    subscribeToNothing,
    () => true,
    () => false,
  );
  const moment = parseUtcTimestamp(utc);
  if (moment === undefined) {
    return <span className="text-on-surface-variant">Unknown time</span>;
  }
  const utcIso = formatUtcIso(moment);
  return (
    <time dateTime={utcIso} title={`${utcIso} (UTC)`} className="tabular-nums">
      {inBrowser ? formatLocalTime(moment, { timeZone, locale }) : utcIso}
    </time>
  );
}
