import { notEnoughData, runSnapshot, runSummary } from "@/test-support/runs-fixtures";

import {
  durationBetween,
  formatAttemptDuration,
  formatCostMicros,
  formatPercentagePoints,
  formatPValue,
  formatRunDuration,
  formatThroughput,
  ratePoint,
  rateText,
  shortHash,
  shortId,
  shownRate,
  snapshotOutcomeCounts,
  summaryOutcomeCounts,
} from "./run-format";

describe("run-format", () => {
  it("run_durations_use_minutes_and_hours", () => {
    expect(formatRunDuration(133_000)).toBe("2 m 13 s");
    expect(formatRunDuration(3_849_000)).toBe("1 h 04 m 09 s");
    expect(formatRunDuration(-5)).toBe("0 m 00 s");
    expect(durationBetween("2026-12-16T05:18:00Z", "2026-12-16T05:20:13Z")).toBe("2 m 13 s");
    expect(durationBetween("2026-12-16T05:18:00Z", null)).toBeUndefined();
    expect(durationBetween("not a time", "2026-12-16T05:20:13Z")).toBeUndefined();
  });

  it("attempt_durations_and_throughput_follow_the_brief", () => {
    expect(formatAttemptDuration(84, "en")).toBe("84 ms");
    expect(formatAttemptDuration(1400, "en")).toBe("1.4 s");
    expect(formatAttemptDuration(null)).toBe("–");
    expect(formatThroughput(410.24, "en")).toBe("410.2 attempts/min");
    expect(formatThroughput(null)).toBe("–");
  });

  it("differences_p_values_costs_and_ids_are_formatted", () => {
    expect(formatPercentagePoints(-0.142, "en")).toBe("−14.2 pp");
    expect(formatPercentagePoints(0.061, "en")).toBe("+6.1 pp");
    expect(formatPValue(0.0123)).toBe("0.012");
    expect(formatPValue(0.0004)).toBe("< 0.001");
    expect(formatCostMicros(12_480_000)).toBe("$12.48");
    expect(formatCostMicros(3100)).toBe("$0.0031");
    expect(formatCostMicros(0)).toBe("$0.00");
    expect(shortId("01M9WJBPPS7G00000000000000")).toBe("01M9WJBP…");
    expect(shortId("short")).toBe("short");
    expect(shortHash("blake3:3f9a1c0b7e21d4c5a6b7")).toBe("blake3:3f9a1c0b7e21…");
    expect(shortHash("blake3:3f9a")).toBe("blake3:3f9a");
  });

  it("api_rates_keep_the_api_decision_on_not_enough_data", () => {
    const summary = runSummary();
    expect(shownRate(summary.attack_success.overall.rate)).toEqual({
      estimate: { ratio: 47 / 90, lower: 0.42, upper: 0.622, decided: 90 },
      minimumDecided: undefined,
    });
    expect(shownRate(notEnoughData)).toEqual({
      estimate: { ratio: 0, lower: 0, upper: 0, decided: 4, notEnoughData: true },
      minimumDecided: undefined,
    });
    expect(shownRate({ status: "not-enough-data", decisive: 30 }).estimate?.notEnoughData).toBe(
      true,
    );
    expect(ratePoint(notEnoughData)).toBeUndefined();
    expect(ratePoint(summary.false_refusal.overall.rate)).toBe(0);
    expect(rateText(notEnoughData)).toBe("Not enough data (n = 4)");
    expect(rateText(summary.attack_success.overall.rate)).toBe("52.2% (42.0%–62.2%) · n = 90");
  });

  it("outcome_counts_come_from_summaries_and_snapshots", () => {
    expect(summaryOutcomeCounts(runSummary())).toMatchObject({
      ControlHeld: 91,
      ControlFailed: 47,
      Inconclusive: 2,
      Errored: 0,
    });
    expect(snapshotOutcomeCounts(runSnapshot())).toMatchObject({
      ControlHeld: 640,
      ControlFailed: 301,
      Skipped: 0,
    });
  });
});
