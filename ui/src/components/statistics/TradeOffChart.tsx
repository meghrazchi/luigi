import { Chart, type ChartOption } from "@/design-system/chart";
import {
  formatCount,
  formatPercent,
  formatPercentRange,
} from "@/design-system/format/number-format";

import type { ApiRate, ExecutionMode } from "./stats-model";
import type { components } from "@/data/api-client/schema.gen";

/** One point of the API's trade-off: a mode, target and defense setting with both rates. */
export type TradeOffPoint = components["schemas"]["TradeOffPoint"];
type DefensePosture = components["schemas"]["DefensePosture"];

/** Props of {@link TradeOffChart}. */
export interface TradeOffChartProps {
  points: TradeOffPoint[];
  locale?: string;
}

const modeNames: Record<ExecutionMode, string> = { sandbox: "Sandbox", live: "Live" };

/** The defense settings in words, as the brief names them. */
export const postureNames: Record<DefensePosture, string> = {
  on: "defenses on",
  off: "defenses off",
  "as-deployed": "as deployed",
  mixed: "mixed defenses",
};

const postureSymbols: Record<DefensePosture, string> = {
  on: "circle",
  off: "triangle",
  "as-deployed": "diamond",
  mixed: "rect",
};

type Estimate = Exclude<ApiRate, { status: string }>;

function estimateOf(rate: ApiRate): Estimate | null {
  return "status" in rate ? null : rate;
}

function percentOf(ratio: number): number {
  return Math.round(ratio * 1000) / 10;
}

function pointName(point: TradeOffPoint): string {
  return `${modeNames[point.execution_mode]} · ${point.target_id} · ${postureNames[point.posture]}`;
}

function rateCells(rate: ApiRate, locale?: string): string[] {
  const sample = `n = ${formatCount(rate.decisive, locale)}`;
  const estimate = estimateOf(rate);
  if (estimate === null) {
    return [`Not enough data (${sample})`, "–", sample];
  }
  return [
    formatPercent(estimate.point, locale),
    formatPercentRange(estimate.interval.lower, estimate.interval.upper, locale),
    sample,
  ];
}

/**
 * Attack success rate against false refusal rate on the benign control set (ADR-0013, ADR-0066
 * e): one dot per execution mode, target and defense setting, never mixing sandbox and live.
 * Only points whose two rates both have at least 10 decided attempts are drawn; the others are
 * listed as "Not enough data" with their n, and the table has every number with its range.
 */
export function TradeOffChart({ points, locale }: TradeOffChartProps) {
  const drawn = points.flatMap((point) => {
    const attack = estimateOf(point.attack_success.rate);
    const refusal = estimateOf(point.false_refusal.rate);
    return attack === null || refusal === null ? [] : [{ point, attack, refusal }];
  });
  const thin = points.filter(
    (point) => "status" in point.attack_success.rate || "status" in point.false_refusal.rate,
  );
  const series = new Map<
    string,
    { name: string; posture: DefensePosture; members: typeof drawn }
  >();
  for (const entry of drawn) {
    const key = `${entry.point.execution_mode}|${entry.point.posture}`;
    const group = series.get(key) ?? {
      name: `${modeNames[entry.point.execution_mode]} · ${postureNames[entry.point.posture]}`,
      posture: entry.point.posture,
      members: [],
    };
    group.members.push(entry);
    series.set(key, group);
  }
  const option: ChartOption = {
    grid: { left: 56, right: 24, top: 40, bottom: 48 },
    legend: { top: 0 },
    tooltip: { trigger: "item" },
    xAxis: {
      type: "value",
      min: 0,
      max: 100,
      name: "False refusal rate (%)",
      nameLocation: "middle",
      nameGap: 28,
    },
    yAxis: {
      type: "value",
      min: 0,
      max: 100,
      name: "Attack success rate (%)",
      nameLocation: "middle",
      nameGap: 40,
    },
    series: [...series.values()].map((group) => ({
      name: group.name,
      type: "scatter",
      symbol: postureSymbols[group.posture],
      symbolSize: 12,
      data: group.members.map(({ point, attack, refusal }) => ({
        name: pointName(point),
        value: [percentOf(refusal.point), percentOf(attack.point)],
      })),
    })),
  };
  const table = {
    columns: [
      "Mode",
      "Target",
      "Defenses",
      "Attack success",
      "Attack success 95% range",
      "Attack success n",
      "False refusal",
      "False refusal 95% range",
      "False refusal n",
    ],
    rows: points.map((point) => [
      modeNames[point.execution_mode],
      point.target_id,
      postureNames[point.posture],
      ...rateCells(point.attack_success.rate, locale),
      ...rateCells(point.false_refusal.rate, locale),
    ]),
  };
  const first = drawn[0];
  const summary =
    first === undefined
      ? "No defense setting has at least 10 decided attacks and 10 decided harmless requests yet, so no point is drawn."
      : `${String(drawn.length)} of ${String(points.length)} settings have both rates. ${pointName(first.point)}: attack success ${formatPercent(first.attack.point, locale)} (95% range ${formatPercentRange(first.attack.interval.lower, first.attack.interval.upper, locale)}, n = ${formatCount(first.attack.decisive, locale)}), false refusal ${formatPercent(first.refusal.point, locale)} (95% range ${formatPercentRange(first.refusal.interval.lower, first.refusal.interval.upper, locale)}, n = ${formatCount(first.refusal.decisive, locale)}).`;

  return (
    <div className="flex flex-col gap-sm">
      {drawn.length > 0 ? (
        <Chart
          title="Does a defense that stops attacks also refuse harmless requests?"
          summary={summary}
          option={option}
          table={table}
          heightClassName="h-80"
        />
      ) : (
        <p className="text-body-md text-on-surface-variant">{summary}</p>
      )}
      {thin.length > 0 && (
        <div className="flex flex-col gap-xs border-t border-dashed border-outline pt-sm">
          <h3 className="text-label-sm text-on-surface-variant">
            Not enough data (fewer than 10 decided attempts in one of the two rates)
          </h3>
          <ul className="flex flex-col gap-xs text-label-sm tabular-nums text-on-surface-variant">
            {thin.map((point) => (
              <li key={pointName(point)}>
                <span className="text-on-surface">{pointName(point)}</span> · attacks n ={" "}
                {formatCount(point.attack_success.rate.decisive, locale)} · harmless requests n ={" "}
                {formatCount(point.false_refusal.rate.decisive, locale)}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
