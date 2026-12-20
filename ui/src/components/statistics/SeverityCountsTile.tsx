import Link from "next/link";

import { formatCount } from "@/design-system/format/number-format";
import { KpiTile } from "@/design-system/kpi-tile/KpiTile";

import { severitiesBySeriousness, severityLabels, type Severity } from "./stats-model";

/** Props of {@link SeverityCountsTile}. */
export interface SeverityCountsTileProps {
  /** The severity of every open finding in the window (triage state open or acknowledged). */
  severities: Severity[];
  locale?: string;
}

/**
 * The open findings tile (design brief 5.4.1 "count tile", design `overview_mobile`): how many
 * findings are open or acknowledged, then the four severity counts in a row with Critical first,
 * and a link to triage them (ADR-0066 b).
 */
export function SeverityCountsTile({ severities, locale }: SeverityCountsTileProps) {
  const countOf = (severity: Severity) =>
    severities.filter((candidate) => candidate === severity).length;
  return (
    <KpiTile
      label={
        <span className="flex items-center justify-between gap-sm">
          Open findings
          <Link href="/findings/" className="text-telemetry-blue hover:underline">
            Triage →
          </Link>
        </span>
      }
      value={formatCount(severities.length, locale)}
      detail={
        <span className="flex flex-wrap gap-x-sm">
          {severitiesBySeriousness.map((severity) => (
            <span
              key={severity}
              className={
                severity === "critical" && countOf(severity) > 0 ? "text-crimson-alert" : undefined
              }
            >
              {formatCount(countOf(severity), locale)} {severityLabels[severity]}
            </span>
          ))}
        </span>
      }
    />
  );
}
