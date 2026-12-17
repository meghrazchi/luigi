"use client";

import { useSyncExternalStore } from "react";

import { formatLocalTime, formatUtcIso, parseUtcTimestamp } from "./time-format";
import { useTimeZonePreference } from "./time-zone-preference";

/** Props of {@link LocalTime}. */
export interface LocalTimeProps {
  /** ISO 8601 UTC timestamp from the API, such as `2026-12-15T10:00:53Z`. */
  utc: string;
  /**
   * IANA zone to show; defaults to the zone chosen in Settings, else the browser's zone
   * (ADR-0043).
   */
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
  const preferredZone = useTimeZonePreference();
  const moment = parseUtcTimestamp(utc);
  if (moment === undefined) {
    return <span className="text-on-surface-variant">Unknown time</span>;
  }
  const utcIso = formatUtcIso(moment);
  return (
    <time dateTime={utcIso} title={`${utcIso} (UTC)`} className="tabular-nums">
      {inBrowser
        ? formatLocalTime(moment, { timeZone: timeZone ?? preferredZone ?? undefined, locale })
        : utcIso}
    </time>
  );
}
