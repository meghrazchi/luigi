"use client";

import { useEffect, useRef, useState } from "react";

import { usePrefersReducedMotion } from "../motion/use-prefers-reduced-motion";
import { chartUpdateIntervalMs, withChartDefaults } from "./chart-accessibility";
import { chartThemeName } from "./chart-theme";
import type { ChartOption, ChartRenderer } from "./chart-option";
import { initChart } from "./echarts-setup";

/** Props of {@link ChartCanvas}. */
export interface ChartCanvasProps {
  option: ChartOption;
  renderer: ChartRenderer;
  /** Accessible name of the drawing; ECharts `aria` adds its generated description. */
  label: string;
  className?: string;
}

type ChartInstance = ReturnType<typeof initChart>;

/**
 * The ECharts drawing behind `<Chart>`. Creates one instance per renderer, updates it with
 * `setOption` (never re-creates it), at most 4 times a second, resizes with its container and
 * disposes on unmount. Loaded lazily, so ECharts never weighs on a page's first load.
 */
export default function ChartCanvas({ option, renderer, label, className }: ChartCanvasProps) {
  // A callback ref in state: the chart is created once the element exists, and again only when
  // the element or the renderer changes.
  const [container, setContainer] = useState<HTMLDivElement | null>(null);
  const chartRef = useRef<ChartInstance | null>(null);
  const lastAppliedAt = useRef(Number.NEGATIVE_INFINITY);
  const prefersReducedMotion = usePrefersReducedMotion();

  useEffect(() => {
    if (container === null) {
      return undefined;
    }
    const chart = initChart(container, chartThemeName, { renderer });
    chartRef.current = chart;
    lastAppliedAt.current = Number.NEGATIVE_INFINITY;
    const resizeObserver = new ResizeObserver(() => {
      chart.resize();
    });
    resizeObserver.observe(container);
    return () => {
      resizeObserver.disconnect();
      chart.dispose();
      chartRef.current = null;
    };
  }, [container, renderer]);

  useEffect(() => {
    const applyOption = () => {
      chartRef.current?.setOption(withChartDefaults(option, prefersReducedMotion), {
        lazyUpdate: true,
      });
      lastAppliedAt.current = performance.now();
    };
    const waitMs = lastAppliedAt.current + chartUpdateIntervalMs - performance.now();
    if (waitMs <= 0) {
      applyOption();
      return undefined;
    }
    const timer = setTimeout(applyOption, waitMs);
    return () => {
      clearTimeout(timer);
    };
  }, [container, option, prefersReducedMotion, renderer]);

  return <div ref={setContainer} role="img" aria-label={label} className={className} />;
}
