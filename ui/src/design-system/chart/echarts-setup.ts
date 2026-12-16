/**
 * The only file that imports ECharts at run time. It registers just the chart types the designs
 * and the design brief use (bar and stacked bar, line, scatter, heatmap, custom for confidence
 * whiskers) and the components they need, so `echarts/core` tree-shakes the rest (ADR-0014).
 * It is loaded on demand with the chart canvas, never in a page's first load.
 */
import { BarChart, CustomChart, HeatmapChart, LineChart, ScatterChart } from "echarts/charts";
import {
  AriaComponent,
  DataZoomComponent,
  GridComponent,
  LegendComponent,
  MarkLineComponent,
  TooltipComponent,
  VisualMapComponent,
} from "echarts/components";
import { init, registerTheme, use as registerEchartsModules } from "echarts/core";
import { CanvasRenderer, SVGRenderer } from "echarts/renderers";

import { chartThemeName, luigiChartTheme } from "./chart-theme";

registerEchartsModules([
  BarChart,
  LineChart,
  ScatterChart,
  HeatmapChart,
  CustomChart,
  AriaComponent,
  GridComponent,
  TooltipComponent,
  LegendComponent,
  DataZoomComponent,
  VisualMapComponent,
  MarkLineComponent,
  CanvasRenderer,
  SVGRenderer,
]);

registerTheme(chartThemeName, luigiChartTheme);

export { init as initChart };
