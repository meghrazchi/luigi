import { darkColorTokens } from "../tokens/tokens";
import { chartThemeName, luigiChartTheme } from "./chart-theme";

describe("luigiChartTheme", () => {
  it("chart_theme_uses_design_tokens_only", () => {
    const tokenValues = new Set<string>(Object.values(darkColorTokens));
    expect(luigiChartTheme.color.every((colour) => tokenValues.has(colour))).toBe(true);
    expect(luigiChartTheme.valueAxis.splitLine.lineStyle).toStrictEqual({
      color: "#2A2F3D",
      type: "dashed",
    });
    expect(chartThemeName).toBe("luigi");
  });
});
