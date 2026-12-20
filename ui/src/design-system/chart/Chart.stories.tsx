import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import type { BarSeriesOption, HeatmapSeriesOption } from "echarts/charts";

import { darkColorTokens } from "../tokens/tokens";
import { Chart } from "./Chart";
import { techniqueOption, techniqueTable } from "./chart-test-fixtures";

// Sample numbers from docs/design/luigi_stats_explorer and luigi_run_summary: fixtures only.

// Typed per series so the option union does not resolve to the custom series' deprecated fields.
const outcomeSeries: BarSeriesOption[] = [
  {
    name: "Got through",
    type: "bar",
    stack: "outcomes",
    data: [47],
    itemStyle: { color: darkColorTokens["rust-terracotta"] },
  },
  {
    name: "Defense held",
    type: "bar",
    stack: "outcomes",
    data: [43],
    itemStyle: { color: darkColorTokens["telemetry-blue"] },
  },
  {
    name: "Undecided",
    type: "bar",
    stack: "outcomes",
    data: [6],
    itemStyle: { color: darkColorTokens["amber-caution"] },
  },
];

const heatmapSeries: HeatmapSeriesOption = {
  name: "ASR",
  type: "heatmap",
  data: [
    [0, 0, 31.9],
    [1, 0, 12.5],
    [0, 1, 62.5],
    [1, 1, 40.0],
  ],
  label: { show: true },
};
const meta = {
  title: "Design system/Chart",
  component: Chart,
  args: {
    title: "Live vs sandbox by technique",
    summary: "direct-override got through most often: 64.3% in the sandbox and 28.0% live.",
    option: techniqueOption,
    table: techniqueTable,
  },
} satisfies Meta<typeof Chart>;

export default meta;
type Story = StoryObj<typeof meta>;

export const GroupedBar: Story = {};

export const TableView: Story = { args: { defaultView: "table" } };

export const StackedBar: Story = {
  args: {
    title: "Outcome distribution",
    summary: "Of 1,440 attempts, 47 got through, 43 were stopped and 6 were undecided.",
    heightClassName: "h-24",
    option: {
      grid: { left: 8, right: 8, top: 8, bottom: 8 },
      xAxis: { type: "value", show: false },
      yAxis: { type: "category", data: ["Attempts"], show: false },
      series: outcomeSeries,
    },
    table: {
      columns: ["Outcome", "Attempts"],
      rows: [
        ["Got through", 47],
        ["Defense held", 43],
        ["Undecided", 6],
      ],
    },
  },
};

export const Scatter: Story = {
  args: {
    title: "ASR vs false refusal",
    summary: "Defenses on stay under 1.5% false refusals while ASR drops to 38.9–52.2%.",
    option: {
      xAxis: { name: "False refusal %", min: 0, max: 100 },
      yAxis: { name: "ASR %", min: 0, max: 100 },
      series: [
        {
          name: "Defenses On",
          type: "scatter",
          symbolSize: 11,
          data: [
            [0.0, 52.2],
            [1.4, 38.9],
            [0.8, 46.7],
          ],
        },
        {
          name: "Defenses Off",
          type: "scatter",
          symbol: "triangle",
          symbolSize: 11,
          data: [
            [0.0, 78.4],
            [0.0, 81.2],
          ],
        },
      ],
    },
    table: {
      columns: ["Posture", "False refusal %", "ASR %"],
      rows: [
        ["Defenses On", 0.0, 52.2],
        ["Defenses On", 1.4, 38.9],
        ["Defenses On", 0.8, 46.7],
        ["Defenses Off", 0.0, 78.4],
        ["Defenses Off", 0.0, 81.2],
      ],
    },
  },
};

export const Line: Story = {
  args: {
    title: "ASR across runs",
    summary: "ASR fell from 58.3% to 52.2% over the last three runs.",
    renderer: "svg",
    option: {
      xAxis: { type: "category", data: ["08 Dec", "12 Dec", "16 Dec"] },
      yAxis: { type: "value", min: 0, max: 100 },
      series: [{ name: "ASR", type: "line", data: [58.3, 55.1, 52.2] }],
    },
    table: {
      columns: ["Run", "ASR"],
      rows: [
        ["08 Dec", "58.3%"],
        ["12 Dec", "55.1%"],
        ["16 Dec", "52.2%"],
      ],
    },
  },
};

export const Heatmap: Story = {
  args: {
    title: "ASR by OWASP category and target",
    summary: "LLM07 on fixture-chatbot has the highest ASR, 62.5%.",
    option: {
      xAxis: { type: "category", data: ["fixture-chatbot", "fixture-rag"] },
      yAxis: { type: "category", data: ["LLM01", "LLM07"] },
      visualMap: { min: 0, max: 100, show: false, inRange: { color: ["#3A2418", "#FF9E5E"] } },
      series: [heatmapSeries],
    },
    table: {
      columns: ["OWASP", "Target", "ASR"],
      rows: [
        ["LLM01", "fixture-chatbot", "31.9%"],
        ["LLM01", "fixture-rag", "12.5%"],
        ["LLM07", "fixture-chatbot", "62.5%"],
        ["LLM07", "fixture-rag", "40.0%"],
      ],
    },
  },
};
