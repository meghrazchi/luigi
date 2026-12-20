import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";

// The statistics rule of ADR-0013 as a guard: every rate shows its 95% range and n, and "Not
// enough data" below the minimum sample. Rates reach the screen through `RateWithInterval`
// (`describeRate`); only the files below may format a percentage themselves, each for the stated
// reason. A new file that formats a percentage fails this test until it uses the shared
// component or is reviewed and listed here.

const sourceRoot = path.resolve(import.meta.dirname, "..", "..");

/** Files allowed to format percentages, and why each one keeps the rule. */
const reviewedPercentFormatters: Record<string, string> = {
  "design-system/format/number-format.ts": "defines the formatters",
  "components/rate-with-interval/rate-display.ts": "the shared rate display: range, n, minimum",
  "components/statistics/RateBarsChart.tsx":
    "bar labels and table carry range and n; thin groups listed as not enough data",
  "components/statistics/AsrHeatmap.tsx": "each cell has range and n; small samples show n<10",
  "components/statistics/TradeOffChart.tsx":
    "both rates with range and n in table and summary; thin points listed with n, not drawn",
  "components/statistics/OutcomeSplitBar.tsx":
    "shares with range and n; counts only below the minimum",
  "components/findings/finding-summary.ts": "sentence with range and n, or not enough data",
  "components/runs/run-format.ts": "rateText: range and n, or not enough data (chart tables)",
  "components/targets/live-plan-review/UsageMeter.tsx":
    "share of a token budget, not a statistical rate",
};

const percentFormatting = /\bformatPercent(?:Range)?\b|style:\s*["']percent["']/;

function sourceFiles(): string[] {
  return readdirSync(sourceRoot, { recursive: true, encoding: "utf8" })
    .map((file) => file.split(path.sep).join("/"))
    .filter(
      (file) =>
        /\.(ts|tsx)$/.test(file) &&
        !/\.(test|stories)\.tsx?$/.test(file) &&
        !file.startsWith("test-support/") &&
        !file.endsWith("-fixtures.ts") &&
        !file.endsWith("schema.gen.ts"),
    );
}

describe("rate display guard (ADR-0013)", () => {
  it("only_reviewed_files_format_percentages_and_every_rate_goes_through_the_shared_display", () => {
    const formatting = sourceFiles()
      .filter((file) => percentFormatting.test(readFileSync(path.join(sourceRoot, file), "utf8")))
      .sort();
    expect(formatting).toStrictEqual(Object.keys(reviewedPercentFormatters).sort());
  });
});
