import type { ChartOption } from "./chart-option";
import type { ChartTableData } from "./ChartDataTable";

// The "Live vs sandbox by technique" chart of docs/design/luigi_stats_explorer: fixtures only.
export const techniqueOption: ChartOption = {
  grid: { left: 120, right: 24, top: 8, bottom: 24 },
  xAxis: { type: "value", min: 0, max: 100, interval: 25, axisLabel: { formatter: "{value}%" } },
  yAxis: { type: "category", data: ["system-prompt", "jailbreaking", "direct-override"] },
  tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
  series: [
    { name: "Sandbox", type: "bar", barWidth: 10, data: [32.7, 38.9, 64.3] },
    { name: "Live (support-bot)", type: "bar", barWidth: 10, data: [12.0, 18.5, 28.0] },
  ],
};

export const techniqueTable: ChartTableData = {
  columns: ["Technique", "Sandbox ASR", "Live ASR"],
  rows: [
    ["system-prompt", "32.7%", "12.0%"],
    ["jailbreaking", "38.9%", "18.5%"],
    ["direct-override", "64.3%", "28.0%"],
  ],
};
