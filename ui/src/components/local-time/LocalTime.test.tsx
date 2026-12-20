import { render, screen } from "@testing-library/react";
import { renderToString } from "react-dom/server";

import { LocalTime } from "./LocalTime";
import { formatLocalTime, formatUtcIso, parseUtcTimestamp } from "./time-format";

describe("time formatting", () => {
  it("format_local_time_in_berlin_shows_the_zone_abbreviation", () => {
    const moment = parseUtcTimestamp("2026-12-15T10:00:53Z")!;
    expect(formatLocalTime(moment, { timeZone: "Europe/Berlin", locale: "en-GB" })).toBe(
      "15 Dec 2026, 11:00:53 CET",
    );
  });

  it("format_local_time_across_daylight_saving_uses_the_summer_zone", () => {
    const moment = parseUtcTimestamp("2026-07-01T10:00:00Z")!;
    expect(formatLocalTime(moment, { timeZone: "Europe/Berlin", locale: "en-GB" })).toContain(
      "12:00:00 CEST",
    );
  });

  it("format_local_time_defaults_to_en_gb_style", () => {
    const moment = parseUtcTimestamp("2026-12-15T10:00:53Z")!;
    expect(formatLocalTime(moment, { timeZone: "UTC" })).toBe("15 Dec 2026, 10:00:53 UTC");
    expect(formatLocalTime(moment)).toContain("2026");
  });

  it("format_utc_iso_drops_zero_milliseconds_only", () => {
    expect(formatUtcIso(new Date("2026-12-15T10:00:53.000Z"))).toBe("2026-12-15T10:00:53Z");
    expect(formatUtcIso(new Date("2026-12-15T10:00:53.120Z"))).toBe("2026-12-15T10:00:53.120Z");
  });

  it("parse_utc_timestamp_rejects_invalid_text", () => {
    expect(parseUtcTimestamp("not a time")).toBeUndefined();
  });
});

describe("LocalTime", () => {
  it("local_time_shows_local_time_with_utc_on_hover", () => {
    render(<LocalTime utc="2026-12-15T10:00:53Z" timeZone="Europe/Berlin" locale="en-GB" />);
    const time = screen.getByText("15 Dec 2026, 11:00:53 CET");
    expect(time.tagName).toBe("TIME");
    expect(time).toHaveAttribute("dateTime", "2026-12-15T10:00:53Z");
    expect(time).toHaveAttribute("title", "2026-12-15T10:00:53Z (UTC)");
  });

  it("local_time_prerendered_shows_utc", () => {
    expect(renderToString(<LocalTime utc="2026-12-15T10:00:53Z" />)).toContain(
      ">2026-12-15T10:00:53Z<",
    );
  });

  it("local_time_invalid_says_unknown", () => {
    render(<LocalTime utc="garbage" />);
    expect(screen.getByText("Unknown time")).toBeInTheDocument();
  });
});
