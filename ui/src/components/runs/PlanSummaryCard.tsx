import type { ReactNode } from "react";

import type { ApiSchema } from "@/data/api-client/api-client";
import { Button } from "@/design-system/button/Button";
import { Chip } from "@/design-system/chip/Chip";
import { formatCount } from "@/design-system/format/number-format";
import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { scenarioCount } from "./PlanChecklist";
import { shortHash } from "./run-format";
import { modelLabel } from "./run-model";

/** Props of {@link PlanSummaryCard}. */
export interface PlanSummaryCardProps {
  /** The dry run; `undefined` while it is computed or when it failed. */
  plan: ApiSchema<"PlannedRun"> | undefined;
  /** Shown instead of the numbers, such as the API's refusal. */
  notice?: ReactNode;
  onStart: () => void;
  /** Why Start is not possible now; the button is disabled with this reason. */
  startDisabledReason?: string;
  starting?: boolean;
}

function SummaryRow({ term, children }: { term: string; children: ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-md py-sm">
      <dt className="text-on-surface-variant">{term}</dt>
      <dd className="text-right">{children}</dd>
    </div>
  );
}

/**
 * The sticky plan summary of New run (design brief 4.6): what exactly will run, from the dry run,
 * and the one primary action "Start sandbox run". There is no confirmation: sandbox is safe and the
 * dry run is the preview.
 */
export function PlanSummaryCard({
  plan,
  notice,
  onStart,
  startDisabledReason,
  starting = false,
}: PlanSummaryCardProps) {
  let body: ReactNode;
  if (notice !== undefined) {
    body = notice;
  } else if (plan === undefined) {
    body = <Skeleton label="Computing the dry run" className="h-40" />;
  } else {
    body = (
      <dl className="divide-y divide-outline text-body-md tabular-nums">
        <SummaryRow term="Category">
          <span className="font-mono text-mono-sm">{plan.category}</span>
        </SummaryRow>
        <SummaryRow term="Model">{modelLabel(plan.model)}</SummaryRow>
        <SummaryRow term="Scenarios">{scenarioCount(plan.scenarios.length)}</SummaryRow>
        <SummaryRow term="Attempts">
          <span className="font-headline text-title-md">{formatCount(plan.attempt_count)}</span>
        </SummaryRow>
        <SummaryRow term="Parallelism">{formatCount(plan.parallel_attempts)}</SummaryRow>
        <SummaryRow term="Plan hash">
          <span className="font-mono text-mono-sm text-on-surface-variant" title={plan.plan_hash}>
            {shortHash(plan.plan_hash)}
          </span>
        </SummaryRow>
      </dl>
    );
  }
  return (
    <aside
      aria-labelledby="plan-summary-title"
      className="flex flex-col gap-lg rounded-lg border border-outline bg-surface-container p-xl lg:sticky lg:top-20"
    >
      <div className="flex items-center justify-between">
        <h2 id="plan-summary-title" className="font-title text-title-md text-on-surface">
          Plan summary
        </h2>
        <Chip tone="neutral">Sandbox</Chip>
      </div>
      {body}
      <Button
        variant="primary"
        size="lg"
        icon="play_arrow"
        className="w-full"
        onClick={onStart}
        loading={starting}
        disabled={startDisabledReason !== undefined}
        disabledReason={startDisabledReason}
      >
        Start sandbox run
      </Button>
    </aside>
  );
}
