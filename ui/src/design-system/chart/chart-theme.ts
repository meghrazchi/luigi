import { darkColorTokens } from "../tokens/tokens";

/** The name the Luigi theme is registered under in ECharts. */
export const chartThemeName = "luigi";

/**
 * The designs' chart look as an ECharts theme: dark surfaces, dashed `outline` split lines, muted
 * labels (as in `luigi_stats_explorer`). Series colours default to the designs' categorical
 * order; status charts set their own colours (design brief 5.8).
 */
export const luigiChartTheme = {
  color: [
    darkColorTokens["telemetry-blue"],
    darkColorTokens["rust-terracotta"],
    darkColorTokens["flow-rag"],
    darkColorTokens["cool-gray"],
    darkColorTokens["luigi-emerald"],
    darkColorTokens["amber-caution"],
  ],
  backgroundColor: "transparent",
  textStyle: { fontFamily: "Geist, sans-serif", color: darkColorTokens["on-surface-variant"] },
  categoryAxis: {
    axisLine: { lineStyle: { color: darkColorTokens.outline } },
    axisTick: { show: false },
    axisLabel: { color: darkColorTokens["on-surface"] },
    splitLine: { show: false },
  },
  valueAxis: {
    axisLine: { show: false },
    axisLabel: { color: darkColorTokens["on-surface-variant"] },
    splitLine: { lineStyle: { color: darkColorTokens.outline, type: "dashed" } },
  },
  legend: { textStyle: { color: darkColorTokens["on-surface-variant"] } },
  tooltip: {
    backgroundColor: darkColorTokens["elevated-charcoal"],
    borderColor: darkColorTokens.outline,
    textStyle: { color: darkColorTokens["on-surface"] },
  },
};
