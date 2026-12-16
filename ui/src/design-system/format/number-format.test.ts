import { formatCount, formatPercent, formatPercentRange } from "./number-format";

describe("number formatting", () => {
  it("format_percent_uses_one_decimal", () => {
    expect(formatPercent(0.5222, "en-GB")).toBe("52.2%");
    expect(formatPercent(0, "en-GB")).toBe("0.0%");
  });

  it("format_percent_range_uses_an_en_dash", () => {
    expect(formatPercentRange(0.42, 0.622, "en-GB")).toBe("42.0–62.2%");
  });

  it("format_count_groups_thousands_by_locale", () => {
    expect(formatCount(17280, "en-GB")).toBe("17,280");
    expect(formatCount(17280, "de-DE")).toBe("17.280");
  });

  it("formatting_without_locale_uses_the_default_locale", () => {
    expect(formatCount(5)).toBe("5");
    expect(formatPercent(1)).toContain("100");
    expect(formatPercentRange(0, 1)).toContain("–");
  });
});
