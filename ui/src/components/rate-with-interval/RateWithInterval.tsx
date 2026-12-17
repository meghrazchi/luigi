import { KpiTile } from "@/design-system/kpi-tile/KpiTile";

import { describeRate, minimumDecidedAttempts, type RateEstimate } from "./rate-display";

/** Props of {@link RateWithInterval}. */
export interface RateWithIntervalProps {
  /** The rate from the API, or `null` when the group has no attempts. */
  estimate: RateEstimate | null;
  /** `inline` for tables and lists, `tile` for KPI tiles. */
  variant?: "inline" | "tile";
  /** The metric name for tiles, such as "Attack success rate". */
  label?: string;
  /** Marks numbers of a running run (design brief 5.5 "Provisional"). */
  provisional?: boolean;
  minimumDecided?: number;
  locale?: string;
}

function notEnoughDataHelp(minimumDecided: number): string {
  return `At least ${String(minimumDecided)} decided attempts are needed for a meaningful rate. Run more trials.`;
}

/**
 * Every rate with its 95% range and n, and "Not enough data" below the minimum sample, so a
 * rate is never shown without how sure it is (design brief 5.1, 5.5).
 */
export function RateWithInterval({
  estimate,
  variant = "inline",
  label = "Rate",
  provisional = false,
  minimumDecided = minimumDecidedAttempts,
  locale,
}: RateWithIntervalProps) {
  const display = describeRate(estimate, minimumDecided, locale);
  const provisionalNote = provisional ? " · provisional" : "";

  if (variant === "tile") {
    if (display.kind === "no-attempts") {
      return (
        <KpiTile
          label={label}
          value="–"
          valueSize="headline"
          border="dashed"
          detail="No attempts"
        />
      );
    }
    if (display.kind === "not-enough-data") {
      return (
        <KpiTile
          label={label}
          value={`Not enough data (${display.sampleSize})`}
          valueSize="headline"
          border="dashed"
          detail={
            display.decided < minimumDecided
              ? `${String(display.decided)} decided attempts; at least ${String(minimumDecided)} needed. Run more trials.`
              : `${String(display.decided)} decided attempts are too few for a rate. Run more trials.`
          }
        />
      );
    }
    return (
      <KpiTile
        label={label}
        value={display.value}
        detail={`95% range ${display.range} · ${display.sampleSize}${provisionalNote}`}
      />
    );
  }

  if (display.kind === "no-attempts") {
    return (
      <span title="No attempts" className="tabular-nums text-on-surface-variant">
        –<span className="sr-only"> No attempts</span>
      </span>
    );
  }
  if (display.kind === "not-enough-data") {
    return (
      <span
        title={notEnoughDataHelp(minimumDecided)}
        className="tabular-nums text-on-surface-variant"
      >
        Not enough data ({display.sampleSize})
      </span>
    );
  }
  return (
    <span className="tabular-nums">
      {display.value}{" "}
      <span className="text-on-surface-variant">
        ({display.range}) · {display.sampleSize}
        {provisionalNote}
      </span>
    </span>
  );
}
