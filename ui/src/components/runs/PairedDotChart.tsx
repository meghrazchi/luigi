import type { ScatterSeriesOption } from "echarts/charts";

import { Chart, type ChartOption } from "@/design-system/chart";
import { darkColorTokens } from "@/design-system/tokens/tokens";

/** One row of a {@link PairedDotChart}: two rates of the same group, as ratios. */
export interface PairedDotRow {
  /** The group, such as a technique ID. */
  label: string;
  /** The hollow dot (baseline, or defenses off); `undefined` without enough data. */
  first: number | undefined;
  /** The filled dot (candidate, or defenses on); `undefined` without enough data. */
  second: number | undefined;
  /** The text of each rate for the table view, with range and n. */
  firstText: string;
  secondText: string;
}

/** Props of {@link PairedDotChart}. */
export interface PairedDotChartProps {
  title: string;
  summary: string;
  /** Names of the two dots, such as "Defenses off" and "Defenses on". */
  firstName: string;
  secondName: string;
  rows: PairedDotRow[];
}

function percentOrNull(ratio: number | undefined): number | null {
  return ratio === undefined ? null : Math.round(ratio * 1000) / 10;
}

/** The ECharts option of a paired dot plot on a 0–100% axis (design brief 5.4.4 and 5.4.8). */
export function pairedDotOption({
  firstName,
  secondName,
  rows,
}: Pick<PairedDotChartProps, "firstName" | "secondName" | "rows">): ChartOption {
  return {
    grid: { left: 140, right: 24, top: 12, bottom: 40 },
    tooltip: { trigger: "axis", valueFormatter: (value) => `${String(value)}%` },
    legend: { bottom: 0 },
    xAxis: { type: "value", min: 0, max: 100, interval: 25, axisLabel: { formatter: "{value}%" } },
    yAxis: { type: "category", data: rows.map((row) => row.label) },
    series: [
      {
        name: firstName,
        type: "scatter",
        symbol: "emptyCircle",
        symbolSize: 10,
        data: rows.map((row) => percentOrNull(row.first)),
        itemStyle: { color: darkColorTokens["cool-gray"], borderWidth: 2 },
      } satisfies ScatterSeriesOption,
      {
        name: secondName,
        type: "scatter",
        symbolSize: 10,
        data: rows.map((row) => percentOrNull(row.second)),
        itemStyle: { color: darkColorTokens["telemetry-blue"] },
      } satisfies ScatterSeriesOption,
    ],
  };
}

/**
 * A paired dot ("dumbbell") chart: a hollow and a filled dot per group, with "Show as table" giving
 * the same rates with range and n. Groups without enough data have no dot, never a guess.
 */
export function PairedDotChart({
  title,
  summary,
  firstName,
  secondName,
  rows,
}: PairedDotChartProps) {
  return (
    <Chart
      title={title}
      summary={summary}
      heightClassName={rows.length > 6 ? "h-96" : "h-60"}
      option={pairedDotOption({ firstName, secondName, rows })}
      table={{
        columns: ["Group", firstName, secondName],
        rows: rows.map((row) => [row.label, row.firstText, row.secondText]),
      }}
    />
  );
}
