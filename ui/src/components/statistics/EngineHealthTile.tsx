import { formatCount } from "@/design-system/format/number-format";
import { Icon } from "@/design-system/icon/Icon";
import { KpiTile } from "@/design-system/kpi-tile/KpiTile";

import type { components } from "@/data/api-client/schema.gen";

/** Props of {@link EngineHealthTile}. */
export interface EngineHealthTileProps {
  health: components["schemas"]["EngineHealth"];
  locale?: string;
}

const problemLabels = [
  ["errored", "errors"],
  ["timed_out", "timed out"],
  ["interrupted", "interrupted"],
  ["blocked_by_safety_policy", "blocked for safety"],
  ["unfinished", "unfinished"],
] as const;

/**
 * The engine health status tile (design brief 5.4.1): "All attempts ran cleanly" or the engine
 * problems in amber. Retries are reported but are not a problem on their own.
 */
export function EngineHealthTile({ health, locale }: EngineHealthTileProps) {
  const problems = problemLabels
    .filter(([field]) => health[field] > 0)
    .map(([field, label]) => `${formatCount(health[field], locale)} ${label}`);
  const retried = `${formatCount(health.retried, locale)} retried · ${formatCount(health.skipped, locale)} skipped`;
  if (problems.length === 0) {
    return (
      <KpiTile
        label="Engine health"
        valueSize="headline"
        valueClassName="text-luigi-emerald"
        value={
          <span className="flex items-center gap-xs">
            <Icon name="check_circle" />
            All clean
          </span>
        }
        detail={`All attempts ran cleanly · ${retried}`}
      />
    );
  }
  return (
    <KpiTile
      label="Engine health"
      valueSize="headline"
      valueClassName="text-amber-caution"
      value={
        <span className="flex items-center gap-xs">
          <Icon name="warning" />
          {problems.join(", ")}
        </span>
      }
      detail={retried}
    />
  );
}
