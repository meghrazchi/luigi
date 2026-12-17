"use client";

import { lazy, Suspense, useId, useState } from "react";

import { Button } from "../button/Button";
import { joinClassNames } from "../class-names/class-names";
import { Skeleton } from "../skeleton/Skeleton";
import type { ChartOption, ChartRenderer } from "./chart-option";
import { ChartDataTable, type ChartTableData } from "./ChartDataTable";

const ChartCanvas = lazy(() => import("./ChartCanvas"));

/** Props of {@link Chart}. */
export interface ChartProps {
  /** The chart's question or statement, such as "Which techniques got through most often?". */
  title: string;
  /** A one-sentence text summary with the key numbers, read by screen readers (design brief 2.2). */
  summary: string;
  /** The ECharts option. Only the registered chart types and components type-check. */
  option: ChartOption;
  /** The same numbers as a table, for "Show as table". */
  table: ChartTableData;
  renderer?: ChartRenderer;
  /** Height class of the drawing, such as `h-64`. */
  heightClassName?: string;
  /** Start in the table view, for example on small screens. */
  defaultView?: "chart" | "table";
}

/**
 * The one chart component of the UI (ADR-0014): Apache ECharts loaded on demand, `aria` and decal
 * patterns always on, a text summary, and a "Show as table" toggle with the same numbers.
 */
export function Chart({
  title,
  summary,
  option,
  table,
  renderer = "canvas",
  heightClassName = "h-64",
  defaultView = "chart",
}: ChartProps) {
  const [view, setView] = useState(defaultView);
  const summaryId = useId();
  const showingTable = view === "table";
  return (
    <figure aria-label={title} aria-describedby={summaryId} className="flex flex-col gap-sm">
      <div className="flex justify-end">
        <Button
          variant="ghost"
          aria-pressed={showingTable}
          onClick={() => {
            setView(showingTable ? "chart" : "table");
          }}
        >
          {showingTable ? "Show as chart" : "Show as table"}
        </Button>
      </div>
      {showingTable ? (
        <ChartDataTable caption={title} table={table} />
      ) : (
        <Suspense
          fallback={<Skeleton label={`Loading the chart: ${title}`} className={heightClassName} />}
        >
          <ChartCanvas
            option={option}
            renderer={renderer}
            label={title}
            className={joinClassNames("w-full", heightClassName)}
          />
        </Suspense>
      )}
      <figcaption id={summaryId} className="text-label-sm text-on-surface-variant">
        {summary}
      </figcaption>
    </figure>
  );
}
