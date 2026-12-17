// Only the wrapper and types are exported: ECharts itself loads lazily through ChartCanvas.
export * from "./Chart";
export type { ChartOption, ChartRenderer } from "./chart-option";
export type { ChartTableData } from "./ChartDataTable";
