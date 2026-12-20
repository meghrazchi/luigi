import { Chart, type ChartOption } from "@/design-system/chart";
import {
  formatCount,
  formatPercent,
  formatPercentRange,
} from "@/design-system/format/number-format";
import { darkColorTokens } from "@/design-system/tokens/tokens";

import { sortByRate, type OutcomeRate } from "./stats-model";

/** One bar: a group (technique, plan, OWASP category …) and its attack success rate. */
export interface RateBar {
  id: string;
  label: string;
  rate: OutcomeRate;
}

/** Props of {@link RateBarsChart}. */
export interface RateBarsChartProps {
  /** The chart's question, such as "Which techniques got through most often?". */
  title: string;
  /** The group column name in the table, such as "Technique". */
  groupName: string;
  bars: RateBar[];
  heightClassName?: string;
  locale?: string;
}

function percentOf(ratio: number): number {
  return Math.round(ratio * 1000) / 10;
}

/**
 * Attack success rate bars with 95% whiskers, sorted by point estimate (design brief 5.4.2).
 * Groups with fewer than 10 decided attempts get no bar: they are listed below as "Not enough
 * data" with their n. Bars use the single `status.failed` colour; the table has every number.
 */
export function RateBarsChart({
  title,
  groupName,
  bars,
  heightClassName,
  locale,
}: RateBarsChartProps) {
  const sorted = sortByRate(bars, (bar) => bar.rate.rate);
  const estimated = sorted.flatMap((bar) => {
    const rate = bar.rate.rate;
    return "status" in rate ? [] : [{ bar, rate }];
  });
  const thin = sorted.filter((bar) => "status" in bar.rate.rate);
  // Top of the chart is the highest rate: ECharts draws the first category at the bottom.
  const drawn = [...estimated].reverse();

  const option: ChartOption = {
    grid: { left: 160, right: 160, top: 8, bottom: 24 },
    tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
    xAxis: {
      type: "value",
      min: 0,
      max: 100,
      name: "Attack success rate (%)",
      nameLocation: "middle",
      nameGap: 24,
    },
    yAxis: { type: "category", data: drawn.map(({ bar }) => bar.label) },
    series: [
      {
        name: "Attack success rate",
        type: "bar",
        barWidth: 12,
        color: darkColorTokens["rust-terracotta"],
        data: drawn.map(({ rate }) => ({
          value: percentOf(rate.point),
          label: {
            show: true,
            position: "right",
            color: darkColorTokens["on-surface"],
            formatter: `${formatPercent(rate.point, locale)} (${formatPercentRange(rate.interval.lower, rate.interval.upper, locale)}) n = ${formatCount(rate.decisive, locale)}`,
          },
        })),
      },
      {
        name: "95% range start",
        type: "bar",
        stack: "range",
        barWidth: 2,
        silent: true,
        tooltip: { show: false },
        color: "transparent",
        data: drawn.map(({ rate }) => percentOf(rate.interval.lower)),
      },
      {
        name: "95% range",
        type: "bar",
        stack: "range",
        barWidth: 2,
        barGap: "-100%",
        color: darkColorTokens["on-surface"],
        data: drawn.map(({ rate }) => percentOf(rate.interval.upper - rate.interval.lower)),
      },
    ],
  };

  const tableRows = sorted.map((bar) => {
    const rate = bar.rate.rate;
    const counts = bar.rate.counts;
    const countCells = [
      formatCount(counts.failed, locale),
      formatCount(counts.held, locale),
      formatCount(counts.inconclusive, locale),
    ];
    const sample = `n = ${formatCount(rate.decisive, locale)}`;
    if ("status" in rate) {
      return [bar.label, `Not enough data (${sample})`, "–", "–", sample, ...countCells];
    }
    return [
      bar.label,
      formatPercent(rate.point, locale),
      formatPercent(rate.interval.lower, locale),
      formatPercent(rate.interval.upper, locale),
      sample,
      ...countCells,
    ];
  });

  const top = estimated[0];
  const summary =
    top === undefined
      ? `No ${groupName.toLowerCase()} has enough decided attempts for a rate yet (at least 10 are needed).`
      : `${String(estimated.length)} of ${String(sorted.length)} groups have a rate. Highest: ${top.bar.label} at ${formatPercent(top.rate.point, locale)} (95% range ${formatPercentRange(top.rate.interval.lower, top.rate.interval.upper, locale)}, n = ${formatCount(top.rate.decisive, locale)}).`;

  return (
    <div className="flex flex-col gap-sm">
      {estimated.length > 0 ? (
        <Chart
          title={title}
          summary={summary}
          option={option}
          heightClassName={heightClassName}
          table={{
            columns: [
              groupName,
              "ASR",
              "Lower",
              "Upper",
              "n",
              "Got through",
              "Stopped",
              "Undecided",
            ],
            rows: tableRows,
          }}
        />
      ) : (
        <p className="text-body-md text-on-surface-variant">{summary}</p>
      )}
      {thin.length > 0 && (
        <div className="flex flex-col gap-xs border-t border-dashed border-outline pt-sm">
          <h3 className="text-label-sm text-on-surface-variant">
            Not enough data (fewer than 10 decided attempts)
          </h3>
          <ul className="flex flex-wrap gap-sm text-label-sm tabular-nums text-on-surface-variant">
            {thin.map((bar) => (
              <li
                key={bar.id}
                className="rounded-sm border border-dashed border-outline px-sm py-xs"
              >
                <span className="font-mono text-mono-sm text-on-surface">{bar.label}</span> · n ={" "}
                {formatCount(bar.rate.rate.decisive, locale)}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
