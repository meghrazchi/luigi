/**
 * Time display of ADR-0043 and design brief 2.5: stored and sent as UTC, shown in the user's time
 * zone with its abbreviation, such as `15 Dec 2026, 11:00:53 CET`, with exact UTC on hover.
 */

/** Parses an ISO 8601 UTC timestamp; `undefined` when it is not a valid time. */
export function parseUtcTimestamp(utcTimestamp: string): Date | undefined {
  const parsed = new Date(utcTimestamp);
  return Number.isNaN(parsed.getTime()) ? undefined : parsed;
}

/** Exact UTC in ISO 8601, without milliseconds when they are zero: `2026-12-15T10:00:53Z`. */
export function formatUtcIso(moment: Date): string {
  return moment.toISOString().replace(".000Z", "Z");
}

/** The local time with zone abbreviation, in `timeZone` (default: the browser's zone). */
export function formatLocalTime(
  moment: Date,
  options: { timeZone?: string; locale?: string } = {},
): string {
  return new Intl.DateTimeFormat(options.locale ?? "en-GB", {
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
    timeZone: options.timeZone,
    timeZoneName: "short",
  }).format(moment);
}
