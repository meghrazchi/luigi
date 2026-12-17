import type { ReactNode } from "react";

import { LocalTime } from "@/components/local-time/LocalTime";
import { formatCount } from "@/design-system/format/number-format";
import { KpiTile } from "@/design-system/kpi-tile/KpiTile";
import { Panel } from "@/design-system/panel/Panel";

import { EnvironmentChip, ScopeWindowText } from "../environment-chip/EnvironmentChip";
import type { TargetView } from "../live-target-table/LiveTargetTable";

/** One term and its value in a facts list. */
export function Fact({ term, children }: { term: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-xs">
      <dt className="text-label-sm text-on-surface-variant">{term}</dt>
      <dd className="text-body-md text-on-surface">{children}</dd>
    </div>
  );
}

/** The scope entry and configuration of a live target, without secrets (design brief 4.17). */
export function TargetFacts({ target }: { target: TargetView }) {
  const configuration = target.configuration;
  return (
    <Panel title="Scope and app" description="From the scope file and the target configuration.">
      <dl className="grid grid-cols-1 gap-md sm:grid-cols-2 lg:grid-cols-3">
        <Fact term="Environment">
          <EnvironmentChip environment={target.environment} />
        </Fact>
        <Fact term="Scope window">
          <ScopeWindowText isAuthorizedNow={target.is_authorized_now}>
            <LocalTime utc={target.valid_until} />
          </ScopeWindowText>
          <span className="block text-label-sm text-on-surface-variant">
            from <LocalTime utc={target.valid_from} />
          </span>
        </Fact>
        <Fact term="Hosts Luigi may reach">
          <span className="font-mono text-mono-sm">{target.hosts.join(", ")}</span>
        </Fact>
        <Fact term="Owner">{target.owner}</Fact>
        <Fact term="Model provider">{target.model_provider}</Fact>
        <Fact term="Connector">
          <span className="font-mono text-mono-sm">{configuration?.connector ?? "–"}</span>
        </Fact>
        <Fact term="Endpoint">
          <span className="font-mono text-mono-sm">{configuration?.endpoint ?? "–"}</span>
        </Fact>
        <Fact term="Model">
          <span className="font-mono text-mono-sm">{configuration?.model ?? "–"}</span>
        </Fact>
      </dl>
    </Panel>
  );
}

/**
 * The budget and rate limits of a live target (design `luigi_token_budget_rate_limits`), read
 * only: they live in the target configuration file. Spend history is not available from the API.
 */
export function TargetBudget({ target }: { target: TargetView }) {
  const configuration = target.configuration;
  if (configuration === null) {
    return null;
  }
  return (
    <Panel
      title="Budget and rate limits"
      description="Luigi stops a live run hard at these limits. Change them in the target configuration file."
    >
      <div className="grid grid-cols-1 gap-md sm:grid-cols-3">
        <KpiTile
          label="Per-run token budget"
          value={formatCount(configuration.max_tokens_per_run)}
          detail="tokens; the run stops at this limit"
        />
        <KpiTile
          label="Attempts at once"
          value={formatCount(configuration.concurrency)}
          detail="concurrent requests to the app"
        />
        <KpiTile
          label="Output token limit"
          value={formatCount(configuration.max_output_tokens)}
          detail="sent with each request"
        />
      </div>
      <p className="text-label-sm text-on-surface-variant">
        Spend to date and the cost budget are not available in the web UI yet; the live dry run
        shows the cost estimate against the budget.
      </p>
    </Panel>
  );
}
