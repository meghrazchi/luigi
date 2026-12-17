import { formatCount } from "@/design-system/format/number-format";

import { formatThroughput } from "./run-format";

/** Props of {@link RunProgress}. */
export interface RunProgressProps {
  /** Attempts stored as finished. */
  finished: number;
  /** Attempts started and not finished. */
  inFlight: number;
  /** All attempts of the run: scheduled so far, or planned when that is more. */
  total: number;
  /** Finished attempts per minute; `null` before any time has passed. */
  attemptsPerMinute: number | null;
  /** Time since the run started. */
  elapsedMilliseconds: number;
  locale?: string;
}

/** Below this, the time left is not estimated: throughput is still settling (brief 4.9). */
const minimumElapsedForEstimateMs = 10_000;

/** "About N min left" from the waiting attempts and the throughput, or nothing when unknown. */
export function estimateTimeLeft(
  waiting: number,
  attemptsPerMinute: number | null,
  elapsedMilliseconds: number,
): string | undefined {
  if (
    attemptsPerMinute === null ||
    attemptsPerMinute <= 0 ||
    elapsedMilliseconds < minimumElapsedForEstimateMs ||
    waiting === 0
  ) {
    return undefined;
  }
  const minutes = waiting / attemptsPerMinute;
  return minutes < 1 ? "About 1 min left" : `About ${String(Math.ceil(minutes))} min left`;
}

/**
 * The determinate progress bar of a running run (design brief 5.4.12): finished and in-flight
 * attempts as two shades, and a text line with in flight, waiting, throughput and time left.
 */
export function RunProgress({
  finished,
  inFlight,
  total,
  attemptsPerMinute,
  elapsedMilliseconds,
  locale,
}: RunProgressProps) {
  const safeTotal = Math.max(total, finished + inFlight, 1);
  const waiting = Math.max(0, safeTotal - finished - inFlight);
  const finishedShare = (finished / safeTotal) * 100;
  const inFlightShare = (inFlight / safeTotal) * 100;
  const timeLeft = estimateTimeLeft(waiting, attemptsPerMinute, elapsedMilliseconds);
  const details = [
    `In flight ${formatCount(inFlight, locale)}`,
    `Waiting ${formatCount(waiting, locale)}`,
    `Throughput ${formatThroughput(attemptsPerMinute, locale)}`,
    ...(timeLeft === undefined ? [] : [timeLeft]),
  ];
  return (
    <section
      aria-label="Run progress"
      className="flex flex-col gap-md rounded-lg border border-outline bg-surface-container p-xl"
    >
      <div className="flex flex-col justify-between gap-xs text-body-md tabular-nums md:flex-row md:items-center">
        <span className="font-medium text-on-surface">
          {formatCount(finished, locale)} / {formatCount(total, locale)} finished (
          {Math.floor(finishedShare)}%)
        </span>
        <span className="text-on-surface-variant">{details.join(" · ")}</span>
      </div>
      <div
        role="progressbar"
        aria-label="Finished attempts"
        aria-valuemin={0}
        aria-valuemax={safeTotal}
        aria-valuenow={finished}
        className="flex h-3 w-full overflow-hidden rounded-full border border-outline bg-surface"
      >
        <div className="h-full bg-telemetry-blue" style={{ width: `${String(finishedShare)}%` }} />
        <div
          className="h-full bg-telemetry-blue/35"
          style={{ width: `${String(inFlightShare)}%` }}
        />
      </div>
    </section>
  );
}
