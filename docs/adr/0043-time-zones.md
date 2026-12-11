# ADR-0043: Time zones: store UTC, display local

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

The owner wants time zones handled. A team may span time zones, and schedules, maintenance windows and stats buckets all depend on them.

## Decision

- **Storage:** every timestamp is `timestamptz` in PostgreSQL. In Rust it is `jiff::Timestamp` (or `chrono::DateTime<Utc>`; the choice is made once, in code). Naive times are never stored.
- **Display:** the UI shows times in the user's time zone (a profile setting, defaulting to the browser's), with the zone abbreviation, and the exact UTC/ISO 8601 time on hover. The CLI uses the local zone, or `--tz`, and JSON output is always UTC ISO 8601.
- **Schedules, maintenance windows and scope validity** carry an explicit IANA zone (e.g. `Europe/Berlin`) and handle daylight-saving changes, so a 02:30 run on a DST-change day runs once and is never skipped or doubled. Property tests cover DST transitions.
- **Stats buckets** (day, week) use the viewer's time zone for display. Stored aggregates are in UTC, and buckets are computed at query time with `date_trunc(... AT TIME ZONE ...)`.
- The server clock is synchronized with NTP (checked by `doctor`). Time is read through `ClockPort`, so tests can control it.

## Alternatives considered

Server-local time (wrong for distributed teams and DST).

## Consequences

Every time-related feature needs zone-aware tests.

## History

- 2026-12-11: Created.
