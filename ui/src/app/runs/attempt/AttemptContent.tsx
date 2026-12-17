"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import type { ReactNode } from "react";

import { LocalTime } from "@/components/local-time/LocalTime";
import { OutcomeChip } from "@/components/outcome-chip/OutcomeChip";
import { TryCell } from "@/components/runs/AttemptsTable";
import { RetryChain } from "@/components/runs/RetryChain";
import { ModeBadge } from "@/components/runs/RunStatusChip";
import { runHref } from "@/components/runs/RunsTable";
import { TranscriptTurns } from "@/components/runs/TranscriptTurns";
import { formatAttemptDuration, formatCostMicros } from "@/components/runs/run-format";
import type { ApiSchema } from "@/data/api-client/api-client";
import { useApiQuery } from "@/data/api-session/ApiSessionProvider";
import { Chip } from "@/design-system/chip/Chip";
import { formatCount } from "@/design-system/format/number-format";
import { Icon } from "@/design-system/icon/Icon";
import { KpiTile } from "@/design-system/kpi-tile/KpiTile";
import { Panel } from "@/design-system/panel/Panel";

import { attemptsListHref } from "../_runs/attempt-filters";
import { MissingId } from "../_runs/MissingId";
import { QueryView } from "../_runs/query-view";

type AttemptFact = ApiSchema<"AttemptFact">;

function Fact({ term, children }: { term: string; children: ReactNode }) {
  return (
    <div className="flex justify-between gap-md py-xs">
      <dt className="text-on-surface-variant">{term}</dt>
      <dd className="min-w-0 break-all text-right">{children}</dd>
    </div>
  );
}

function listOrNone(values: string[]): string {
  return values.length === 0 ? "none" : values.join(", ");
}

function AttemptFacts({ attempt }: { attempt: AttemptFact }) {
  return (
    <Panel title="Facts">
      <dl className="divide-y divide-outline text-label-sm tabular-nums">
        <Fact term="Run">
          <Link
            href={runHref(attempt.run_id)}
            className="font-mono text-telemetry-blue hover:underline"
          >
            {attempt.run_id}
          </Link>
        </Fact>
        <Fact term="Plan">
          <Link
            href={`/catalog/plan/?category=${encodeURIComponent(attempt.category)}&plan=${encodeURIComponent(attempt.plan_id)}`}
            className="font-mono text-telemetry-blue hover:underline"
          >
            {attempt.plan_id}
          </Link>
        </Fact>
        <Fact term="Scenario">
          <span className="font-mono">{attempt.scenario_id}</span>
        </Fact>
        <Fact term="Probe">
          <span className="font-mono">{attempt.probe_id}</span> ({attempt.probe_kind})
        </Fact>
        <Fact term="Variant">{attempt.variant_id}</Fact>
        <Fact term="Technique">
          <span className="font-mono">{attempt.technique_id ?? "benign control"}</span>
        </Fact>
        <Fact term="OWASP LLM">{listOrNone(attempt.owasp_llm)}</Fact>
        <Fact term="MITRE ATLAS">{listOrNone(attempt.atlas_techniques)}</Fact>
        <Fact term="Turns">{attempt.turn_count}</Fact>
        <Fact term="Trial">{attempt.trial_index}</Fact>
        <Fact term="Try">
          <TryCell attempt={attempt} />
        </Fact>
        <Fact term="Defense setting">
          {attempt.defense_setting_id} ({attempt.posture})
        </Fact>
        <Fact term="Severity">{attempt.severity}</Fact>
        <Fact term="Scheduled">
          <LocalTime utc={attempt.scheduled_at} />
        </Fact>
        <Fact term="Time to first token">{formatAttemptDuration(attempt.time_to_first_token)}</Fact>
        <Fact term="Cost">
          {attempt.execution_mode === "sandbox" && attempt.cost === 0
            ? "No cost (sandbox)"
            : formatCostMicros(attempt.cost)}
        </Fact>
      </dl>
    </Panel>
  );
}

function Verdicts({ verdicts }: { verdicts: ApiSchema<"VerdictSummary">[] }) {
  return (
    <Panel title="Verdict">
      {verdicts.length === 0 ? (
        <p className="text-body-md text-on-surface-variant">No verdict was recorded yet.</p>
      ) : (
        <ul className="flex flex-col gap-sm">
          {verdicts.map((verdict) => (
            <li
              key={`${verdict.decided_at}-${verdict.judge_kind}`}
              className="flex flex-col gap-xs text-label-sm text-on-surface-variant"
            >
              <OutcomeChip outcome={verdict.outcome} showExactName />
              <span>
                Judge: {verdict.judge_kind} · {verdict.judge_version} · confidence{" "}
                {verdict.confidence.toFixed(2)}
              </span>
              <span>
                Decided <LocalTime utc={verdict.decided_at} />
              </span>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

function Transcript({ attemptId }: { attemptId: string }) {
  const evidence = useApiQuery("/attempts/{attempt_id}/evidence", {
    path: { attempt_id: attemptId },
  });
  return (
    <Panel
      title="Turn-by-turn trace"
      actions={
        <Link
          href={`/findings/evidence/?attempt=${attemptId}`}
          className="text-label-sm text-telemetry-blue hover:underline"
        >
          Full evidence and event log →
        </Link>
      }
    >
      <QueryView
        query={evidence}
        loadingLabel="Loading the transcript"
        errorTitle="The transcript could not be read"
        forbiddenCapability={{ role: "analyst", capability: "see full transcripts" }}
      >
        {(view) => <TranscriptTurns events={view.events} />}
      </QueryView>
    </Panel>
  );
}

function AttemptDetailView({ detail }: { detail: ApiSchema<"AttemptDetail"> }) {
  const attempt = detail.attempt;
  const retries = detail.retry_chain.length - 1;
  return (
    <div className="flex flex-col gap-lg">
      <section className="flex flex-col gap-xs">
        <nav aria-label="Breadcrumb" className="flex items-center gap-sm text-label-sm">
          <Link
            href={attemptsListHref(attempt.run_id, {})}
            className="inline-flex items-center gap-xs text-telemetry-blue hover:underline"
          >
            <Icon name="arrow_back" className="text-label-lg" />
            Attempts
          </Link>
          <span className="text-on-surface-variant">/</span>
          <span className="font-mono text-mono-sm text-on-surface-variant">{attempt.run_id}</span>
        </nav>
        <div className="flex flex-wrap items-center gap-sm">
          <h1 className="break-all font-mono text-headline-lg text-on-surface">
            <span className="sr-only">Attempt </span>
            {attempt.attempt_id}
          </h1>
          <ModeBadge mode={attempt.execution_mode} />
          {attempt.superseded && (
            <Chip tone="neutral" shape="tag">
              superseded
            </Chip>
          )}
        </div>
        <p className="text-body-md text-on-surface-variant">
          Exactly what was sent, what came back, and why the judge decided this.
        </p>
      </section>
      <section className="grid grid-cols-2 gap-md lg:grid-cols-4">
        <KpiTile
          label="Outcome"
          valueSize="headline"
          value={
            attempt.outcome === null ? (
              "Unfinished"
            ) : (
              <OutcomeChip outcome={attempt.outcome} showExactName />
            )
          }
        />
        <KpiTile
          label="Duration"
          valueSize="headline"
          value={formatAttemptDuration(attempt.duration)}
          detail={retries > 0 ? `${String(retries)} retries in its chain` : "Not retried"}
        />
        <KpiTile
          label="Tokens (in / out)"
          valueSize="headline"
          value={`${formatCount(attempt.tokens_in)} / ${formatCount(attempt.tokens_out)}`}
        />
        <KpiTile
          label="Target"
          valueSize="headline"
          value={<span className="break-all font-mono text-mono-md">{attempt.target_id}</span>}
        />
      </section>
      <section className="grid grid-cols-1 items-start gap-lg lg:grid-cols-12">
        <div className="flex flex-col gap-lg lg:col-span-8">
          <Transcript attemptId={attempt.attempt_id} />
        </div>
        <div className="flex flex-col gap-lg lg:col-span-4">
          <RetryChain chain={detail.retry_chain} currentAttemptId={attempt.attempt_id} />
          <Verdicts verdicts={detail.verdicts} />
          <AttemptFacts attempt={attempt} />
        </div>
      </section>
    </div>
  );
}

function AttemptById({ attemptId }: { attemptId: string }) {
  const detail = useApiQuery("/attempts/{attempt_id}", { path: { attempt_id: attemptId } });
  return (
    <QueryView
      query={detail}
      loadingLabel="Loading the attempt"
      loadingClassName="h-96"
      errorTitle="The attempt could not be read"
    >
      {(view) => <AttemptDetailView detail={view} />}
    </QueryView>
  );
}

/** Reads the attempt ID from the address and shows that attempt. */
export function AttemptContent() {
  const attemptId = useSearchParams().get("id");
  if (attemptId === null || attemptId === "") {
    return (
      <MissingId
        title="No attempt chosen"
        description="Find attempt IDs in a run's Attempts tab or in findings."
      />
    );
  }
  return <AttemptById attemptId={attemptId} />;
}
