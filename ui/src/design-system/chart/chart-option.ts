import type {
  BarSeriesOption,
  CustomSeriesOption,
  HeatmapSeriesOption,
  LineSeriesOption,
  ScatterSeriesOption,
} from "echarts/charts";
import type {
  AriaComponentOption,
  DataZoomComponentOption,
  GridComponentOption,
  LegendComponentOption,
  MarkLineComponentOption,
  TooltipComponentOption,
  VisualMapComponentOption,
} from "echarts/components";
import type { ComposeOption } from "echarts/core";

/**
 * The ECharts option type limited to what `echarts-setup.ts` registers. Using a series or component
 * outside this list is a type error, so the tree-shaken bundle and the code cannot drift.
 * Type-only imports: nothing from ECharts loads with this file.
 */
export type ChartOption = ComposeOption<
  | BarSeriesOption
  | LineSeriesOption
  | ScatterSeriesOption
  | HeatmapSeriesOption
  | CustomSeriesOption
  | AriaComponentOption
  | GridComponentOption
  | TooltipComponentOption
  | LegendComponentOption
  | DataZoomComponentOption
  | VisualMapComponentOption
  | MarkLineComponentOption
>;

/** The renderer: canvas by default, SVG only for small printed or exported charts (ADR-0014). */
export type ChartRenderer = "canvas" | "svg";
