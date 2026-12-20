import { formatCount, formatPercent } from "@/design-system/format/number-format";

/** Props of {@link UsageMeter}. */
export interface UsageMeterProps {
  /** Estimated tokens of the run (an over-estimate on purpose). */
  estimatedTokens: number;
  /** The token budget of the run. */
  budgetTokens: number;
}

/**
 * Estimated tokens against the budget as a labelled meter (design `luigi_live_run_confirm`,
 * brief 5.4.11). The numbers are in the text too; the bar only repeats them.
 */
export function UsageMeter({ estimatedTokens, budgetTokens }: UsageMeterProps) {
  const ratio = budgetTokens === 0 ? 1 : Math.min(estimatedTokens / budgetTokens, 1);
  const overBudget = estimatedTokens > budgetTokens;
  const label = `≈ ${formatCount(estimatedTokens)} / ${formatCount(budgetTokens)} tokens (${formatPercent(
    budgetTokens === 0 ? 1 : estimatedTokens / budgetTokens,
  )})`;
  return (
    <div className="flex flex-col gap-xs">
      <span className="text-label-sm tabular-nums text-on-surface">{label}</span>
      <div
        role="meter"
        aria-label="Estimated tokens against the token budget"
        aria-valuemin={0}
        aria-valuemax={budgetTokens}
        aria-valuenow={Math.min(estimatedTokens, budgetTokens)}
        aria-valuetext={label}
        className="h-5 w-full overflow-hidden rounded border border-outline bg-surface-container-high"
      >
        <div
          className={overBudget ? "h-full bg-crimson-alert" : "h-full bg-amber-caution"}
          style={{ width: `${(ratio * 100).toFixed(1)}%` }}
        />
      </div>
    </div>
  );
}
