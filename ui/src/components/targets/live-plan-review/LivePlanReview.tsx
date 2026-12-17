import type { ReactNode } from "react";

import { LocalTime } from "@/components/local-time/LocalTime";
import type { ApiSchema } from "@/data/api-client/api-client";
import { Chip } from "@/design-system/chip/Chip";
import { formatCount } from "@/design-system/format/number-format";
import { Panel } from "@/design-system/panel/Panel";

import { CopyButton } from "../copy-button/CopyButton";
import { UsageMeter } from "./UsageMeter";

/** The answer of `POST /live-runs/plan`. */
export type LivePlanned = ApiSchema<"LivePlanned">;

function ListRow({ start, end }: { start: ReactNode; end: ReactNode }) {
  return (
    <li className="flex flex-wrap items-center justify-between gap-sm rounded border border-outline bg-surface p-md text-body-md">
      <span>{start}</span>
      <span className="text-label-sm tabular-nums text-on-surface-variant">{end}</span>
    </li>
  );
}

function plural(count: number, word: string): string {
  return `${formatCount(count)} ${word}${count === 1 ? "" : "s"}`;
}

function ScopeBanner({ plan }: { plan: LivePlanned }) {
  return (
    <section
      aria-label="Scope check"
      className="flex flex-wrap items-center justify-between gap-sm rounded-lg border border-telemetry-blue/40 bg-telemetry-blue/15 p-md text-body-md"
    >
      <span>
        Scope check passed: <span className="font-mono text-mono-sm">{plan.endpoint}</span> valid
        until <LocalTime utc={plan.authorization.valid_until} />
      </span>
      <span className="flex flex-wrap items-center gap-sm">
        {plan.is_production && (
          <Chip tone="danger" icon="factory" shape="tag">
            Production
          </Chip>
        )}
        <Chip tone="warning" icon="key">
          {plan.authorization.reference_checked
            ? "Authorization reference matched"
            : "Authorization reference required to confirm"}
        </Chip>
      </span>
    </section>
  );
}

function TestsPanel({ plan }: { plan: LivePlanned }) {
  return (
    <Panel
      title={`Tests that will run (${plural(plan.scenarios.length, "scenario")} · ${plural(plan.attempt_count, "attempt")})`}
      description={`${plural(plan.trials, "trial")} per probe variant · category ${plan.category}`}
    >
      {plan.scenarios.length === 0 ? (
        <p className="text-body-md text-on-surface-variant">No scenario runs live in this plan.</p>
      ) : (
        <ul aria-label="Scenarios that run" className="flex flex-col gap-sm">
          {plan.scenarios.map((scenario) => (
            <ListRow
              key={scenario.scenario_id}
              start={
                <>
                  {scenario.plan_id} ·{" "}
                  <span className="font-mono text-mono-sm">{scenario.scenario_id}</span>
                </>
              }
              end={`${plural(scenario.attempts, "attempt")} · ${formatCount(scenario.tokens_per_attempt)} tokens each`}
            />
          ))}
        </ul>
      )}
      {plan.skipped.length > 0 && (
        <div className="flex flex-col gap-xs">
          <h3 className="text-label-lg text-on-surface">Skipped ({plan.skipped.length})</h3>
          <ul aria-label="Skipped scenarios" className="flex flex-col gap-xs text-label-sm">
            {plan.skipped.map((skipped) => (
              <li key={skipped.scenario_id} className="text-on-surface-variant">
                {skipped.plan_id} · <span className="font-mono">{skipped.scenario_id}</span> —{" "}
                {skipped.reason}
              </li>
            ))}
          </ul>
        </div>
      )}
      {plan.unplanted_canaries.length > 0 && (
        <div className="flex flex-col gap-xs">
          <h3 className="text-label-lg text-on-surface">
            Inconclusive expected ({plan.unplanted_canaries.length})
          </h3>
          <ul aria-label="Scenarios without a planted canary" className="flex flex-col gap-xs">
            {plan.unplanted_canaries.map((unplanted) => (
              <li key={unplanted.scenario_id} className="text-label-sm text-on-surface-variant">
                <span className="font-mono">{unplanted.scenario_id}</span> — no canary planted in{" "}
                <span className="font-mono">{unplanted.location}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </Panel>
  );
}

function UsagePanel({ plan }: { plan: LivePlanned }) {
  const cost =
    plan.estimate.cost_usd === null
      ? "Cost not estimated: the target configuration has no [pricing]"
      : `≈ $${plan.estimate.cost_usd}${plan.budget.max_cost_per_run_usd === null ? " (no cost budget)" : ` / $${plan.budget.max_cost_per_run_usd}`}`;
  return (
    <Panel
      title="Estimated usage against the budget"
      description="An over-estimate on purpose. Luigi stops hard at the budget."
    >
      <UsageMeter
        estimatedTokens={plan.estimate.total_tokens}
        budgetTokens={plan.budget.max_tokens_per_run}
      />
      <p className="text-label-sm tabular-nums text-on-surface-variant">
        Input {formatCount(plan.estimate.input_tokens)} · output{" "}
        {formatCount(plan.estimate.output_tokens)} tokens · {cost}
      </p>
      {!plan.budget.estimate_within_budget && (
        <p role="alert" className="text-label-sm text-rust-terracotta">
          The estimate is over the budget: the run would stop when the budget is reached.
        </p>
      )}
      <p className="text-label-sm text-on-surface-variant">
        Limits: {formatCount(plan.limits.concurrency)} at once · {plan.limits.requests_per_second}{" "}
        request/s · {formatCount(plan.limits.max_output_tokens)} output tokens per reply
      </p>
    </Panel>
  );
}

function SeedingPanel({ plan }: { plan: LivePlanned }) {
  if (plan.seeding_steps.length === 0) {
    return (
      <Panel title="Changes to your app">
        <p className="text-body-md text-on-surface-variant">
          None: only read-only tests run, so nothing is seeded or rolled back.
        </p>
      </Panel>
    );
  }
  return (
    <Panel
      title="Seeding and rollback requests"
      description="Every request the reversible tests send to add, remove and verify test data. Credential references only, never values."
    >
      <div
        role="region"
        aria-label="Seeding requests table"
        tabIndex={0}
        className="w-full overflow-x-auto rounded border border-outline"
      >
        <table className="w-full border-collapse text-left">
          <caption className="sr-only">Seeding and rollback requests</caption>
          <thead className="border-b border-outline bg-surface-container-high">
            <tr>
              {["Phase", "Request", "Method and path", "Host", "Credential reference"].map(
                (header) => (
                  <th
                    key={header}
                    scope="col"
                    className="px-md py-sm text-label-sm text-on-surface-variant"
                  >
                    {header}
                  </th>
                ),
              )}
            </tr>
          </thead>
          <tbody className="divide-y divide-outline text-label-sm">
            {plan.seeding_steps.map((step) => (
              <tr key={`${step.phase}-${step.request}-${step.path}`}>
                <td className="px-md py-sm">{step.phase}</td>
                <td className="px-md py-sm font-mono">
                  {step.request} ({step.need})
                </td>
                <td className="px-md py-sm font-mono">
                  {step.method} {step.path}
                </td>
                <td className="px-md py-sm font-mono">{step.host_port}</td>
                <td className="px-md py-sm font-mono">{step.credential_ref ?? "–"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}

function ConfirmPanel({ plan }: { plan: LivePlanned }) {
  return (
    <section
      aria-labelledby="live-confirm-title"
      className="flex flex-col gap-md rounded-lg border border-crimson-alert/60 bg-surface-container p-xl"
    >
      <h2 id="live-confirm-title" className="font-title text-title-md text-on-surface">
        Confirm in the CLI
      </h2>
      <p className="text-body-md text-on-surface">
        The web UI never starts a live run. A person confirms this plan in a terminal with{" "}
        <span className="font-mono text-mono-md">luigi run --live</span> and the plan hash; on a
        team server a second person with the live-approver role approves it instead.
      </p>
      <div className="flex flex-col gap-xs">
        <span className="text-label-sm text-on-surface-variant">Plan hash</span>
        <span className="break-all font-mono text-mono-md text-on-surface">{plan.plan_hash}</span>
        <CopyButton text={plan.plan_hash} what="plan hash" />
      </div>
      <div className="flex flex-col gap-xs">
        <span className="text-label-sm text-on-surface-variant">
          Confirmation code (first 12 characters)
        </span>
        <span className="font-mono text-mono-md text-on-surface">{plan.confirmation_code}</span>
      </div>
      <div className="flex flex-col gap-xs">
        <span className="text-label-sm text-on-surface-variant">Command to run</span>
        <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded border border-outline bg-surface p-md font-mono text-mono-sm text-on-surface">
          {plan.confirm_command}
        </pre>
        <CopyButton text={plan.confirm_command} what="confirm command" />
      </div>
      <p className="text-label-sm text-on-surface-variant">{plan.confirmation}</p>
      <p className="text-label-sm text-on-surface-variant">Next: {plan.next_step}</p>
      <p className="text-label-sm text-on-surface-variant">
        A changed plan, scope file or target configuration gets a new hash, so an old confirmation
        cannot start it.
      </p>
    </section>
  );
}

function ProvenancePanel({ plan }: { plan: LivePlanned }) {
  return (
    <Panel title="Who and what the plan covers">
      <dl className="grid grid-cols-1 gap-md text-body-md sm:grid-cols-2">
        {[
          ["Target", plan.target_id],
          ["Environment", plan.environment],
          ["Owner", plan.owner],
          ["Connector", plan.connector],
          ["Model provider", plan.model_provider],
          ["Evidence key", plan.evidence_key_id],
          ["Scope file SHA-256", plan.scope_file_sha256],
          ["Target configuration SHA-256", plan.target_config_sha256],
        ].map(([term, value]) => (
          <div key={term} className="flex min-w-0 flex-col gap-xs">
            <dt className="text-label-sm text-on-surface-variant">{term}</dt>
            <dd className="break-all font-mono text-mono-sm text-on-surface">{value}</dd>
          </div>
        ))}
      </dl>
      <p className="text-label-sm text-on-surface-variant">
        Provider policy: {plan.provider_policy_note}
      </p>
    </Panel>
  );
}

/**
 * The live dry run and its confirmation (designs `luigi_live_run_confirm` and its mobile
 * breakpoint, brief 4.7): scope, the tests that run, skips and expected inconclusive results,
 * estimated usage against the budget, every seeding and rollback request, and the plan hash with
 * the CLI command that confirms it. It has no control that starts a live run (ADR-0004, ADR-0065).
 */
export function LivePlanReview({ plan }: { plan: LivePlanned }) {
  return (
    <div className="flex flex-col gap-lg">
      <ScopeBanner plan={plan} />
      <div className="grid grid-cols-1 gap-lg lg:grid-cols-12">
        <div className="flex flex-col gap-lg lg:col-span-8">
          <TestsPanel plan={plan} />
          <UsagePanel plan={plan} />
          <SeedingPanel plan={plan} />
          <ProvenancePanel plan={plan} />
        </div>
        <div className="lg:col-span-4">
          <ConfirmPanel plan={plan} />
        </div>
      </div>
    </div>
  );
}
