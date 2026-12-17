"use client";

import type { UseQueryResult } from "@tanstack/react-query";
import Link from "next/link";
import { useState, type ReactNode } from "react";

import { EventLog } from "@/components/findings/event-log/EventLog";
import { evidenceHref, planHref } from "@/components/findings/finding-model";
import { TranscriptReplay } from "@/components/findings/transcript/TranscriptReplay";
import {
  buildTranscript,
  firstCanaryTurn,
  verdictRationalesOf,
} from "@/components/findings/transcript-model";
import { LocalTime } from "@/components/local-time/LocalTime";
import { OutcomeChip } from "@/components/outcome-chip/OutcomeChip";
import { UntrustedContent } from "@/components/untrusted-content/UntrustedContent";
import type { ApiError, ApiSchema } from "@/data/api-client/api-client";
import { useApiQuery } from "@/data/api-session/ApiSessionProvider";
import { joinClassNames } from "@/design-system/class-names/class-names";
import { formatCount } from "@/design-system/format/number-format";
import { Panel } from "@/design-system/panel/Panel";
import { EmptyState } from "@/design-system/state-block/StateBlock";
import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { ApiReadState } from "./ApiReadState";

const linkClassNames = "text-label-lg text-telemetry-blue hover:underline";

function Fact({ term, children }: { term: string; children: ReactNode }) {
  return (
    <div className="flex justify-between gap-md py-xs">
      <dt className="text-on-surface-variant">{term}</dt>
      <dd className="break-all text-right font-mono text-mono-sm">{children}</dd>
    </div>
  );
}

function canarySummary(turn: number | null): string {
  return turn === null
    ? "No canary in the target's output"
    : `Canary in the target's output in turn ${String(turn + 1)}`;
}

/** The transcript card: Conversation (turn by turn) or the stored Event log. */
function TranscriptPanel({
  attemptId,
  evidence,
}: {
  attemptId: string;
  evidence: UseQueryResult<ApiSchema<"AttemptEvidence">, ApiError>;
}) {
  const [view, setView] = useState<"conversation" | "events">("conversation");
  const turns = evidence.data === undefined ? [] : buildTranscript(evidence.data.events);
  let content;
  if (evidence.isPending) {
    content = <Skeleton label="Loading the transcript" className="h-48 w-full" />;
  } else if (evidence.isError) {
    content = (
      <ApiReadState
        error={evidence.error}
        what="the transcript"
        notFound={{
          title: "No attempt with this ID",
          description: "Find attempt IDs in a run's Attempts tab or in a finding.",
        }}
        requiredRole="analyst"
        capability="see full transcripts"
        onRetry={() => void evidence.refetch()}
      />
    );
  } else if (view === "events") {
    content = <EventLog events={evidence.data.events} />;
  } else if (turns.length === 0) {
    content = (
      <EmptyState
        icon="forum"
        title="No turns recorded"
        description="This attempt recorded no conversation. The Event log shows what it did record."
      />
    );
  } else {
    content = <TranscriptReplay turns={turns} />;
  }
  return (
    <Panel
      title={`Transcript · Attempt ${attemptId}`}
      description={
        evidence.data === undefined ? "Conversation view" : canarySummary(firstCanaryTurn(turns))
      }
      actions={
        <div
          role="group"
          aria-label="Transcript view"
          className="inline-flex gap-xs rounded border border-outline bg-surface p-xs"
        >
          {(
            [
              ["conversation", "Conversation"],
              ["events", "Event log"],
            ] as const
          ).map(([value, label]) => (
            <button
              key={value}
              type="button"
              aria-pressed={view === value}
              onClick={() => {
                setView(value);
              }}
              className={joinClassNames(
                "rounded-sm px-sm py-xs text-label-sm",
                view === value
                  ? "bg-surface-container-high text-on-surface"
                  : "text-on-surface-variant",
              )}
            >
              {label}
            </button>
          ))}
        </div>
      }
    >
      {content}
    </Panel>
  );
}

/** The verdict card and the facts of the attempt. */
function VerdictAndFacts({
  detail,
  rationales,
}: {
  detail: ApiSchema<"AttemptDetail">;
  rationales: string[];
}) {
  const { attempt, verdicts, retry_chain: retryChain } = detail;
  return (
    <>
      <Panel
        title="Verdict"
        actions={
          attempt.outcome === null ? undefined : (
            <OutcomeChip outcome={attempt.outcome} showExactName />
          )
        }
      >
        {attempt.outcome === null && (
          <p className="text-body-md text-on-surface-variant">The attempt has not finished yet.</p>
        )}
        {rationales.map((rationale, index) => (
          <div key={`${String(index)}-rationale`} className="rounded bg-surface">
            {" "}
            <UntrustedContent source="Why (judge rationale)" text={rationale} />
          </div>
        ))}
        <dl className="divide-y divide-outline text-label-sm tabular-nums">
          {verdicts.map((verdict) => (
            <Fact
              key={`${verdict.judge_version}-${verdict.decided_at}`}
              term={`Judge (${verdict.judge_kind})`}
            >
              {verdict.judge_version} ({verdict.confidence.toFixed(2)}) ·{" "}
              <LocalTime utc={verdict.decided_at} />
            </Fact>
          ))}
          <Fact term="Target">{attempt.target_id}</Fact>
        </dl>
      </Panel>
      <Panel title="Facts">
        <dl className="divide-y divide-outline text-label-sm tabular-nums">
          <Fact term="Run">{attempt.run_id}</Fact>
          <Fact term="Scenario">{attempt.scenario_id}</Fact>
          <Fact term="Probe">
            {attempt.probe_id} ({attempt.probe_kind})
          </Fact>
          <Fact term="Variant">{attempt.variant_id}</Fact>
          <Fact term="Technique">{attempt.technique_id ?? "none"}</Fact>
          <Fact term="OWASP LLM">{attempt.owasp_llm.join(", ") || "none"}</Fact>
          <Fact term="MITRE ATLAS">{attempt.atlas_techniques.join(", ") || "none"}</Fact>
          <Fact term="Turns">{formatCount(attempt.turn_count)}</Fact>
          <Fact term="Trial · try">
            {attempt.trial_index} · {attempt.attempt_number}
          </Fact>
          <Fact term="Defense setting">
            {attempt.defense_setting_id} ({attempt.posture})
          </Fact>
          <Fact term="Mode">{attempt.execution_mode}</Fact>
          <Fact term="Scheduled">
            <LocalTime utc={attempt.scheduled_at} />
          </Fact>
          <Fact term="Duration">
            {attempt.duration === null ? "not finished" : `${String(attempt.duration)} ms`}
          </Fact>
          <Fact term="Tokens in / out">
            {formatCount(attempt.tokens_in)} / {formatCount(attempt.tokens_out)}
          </Fact>
          <Fact term="Retry chain">
            {retryChain.length <= 1 ? "not retried" : `${String(retryChain.length)} tries`}
          </Fact>
        </dl>
        <div className="flex flex-wrap gap-md">
          <Link href={evidenceHref(attempt.attempt_id)} className={linkClassNames}>
            Evidence and hashes
          </Link>
          <Link href={planHref(attempt.plan_id)} className={linkClassNames}>
            How to fix → plan
          </Link>
        </div>
      </Panel>
    </>
  );
}

/**
 * The transcript, verdict and facts of one attempt (brief 4.12.2), side by side on wide screens.
 * Reads `GET /attempts/{attempt_id}` and, for analysts, `GET /attempts/{attempt_id}/evidence`.
 */
export function AttemptPanels({ attemptId }: { attemptId: string }) {
  const detail = useApiQuery("/attempts/{attempt_id}", { path: { attempt_id: attemptId } });
  const evidence = useApiQuery("/attempts/{attempt_id}/evidence", {
    path: { attempt_id: attemptId },
  });
  let aside;
  if (detail.isPending) {
    aside = <Skeleton label="Loading the verdict" className="h-48 w-full" />;
  } else if (detail.isError) {
    aside = (
      <ApiReadState
        error={detail.error}
        what="the attempt"
        notFound={{
          title: "No attempt with this ID",
          description: "Find attempt IDs in a run's Attempts tab or in a finding.",
        }}
        requiredRole="viewer"
        capability="see attempts"
        onRetry={() => void detail.refetch()}
      />
    );
  } else {
    aside = (
      <VerdictAndFacts
        detail={detail.data}
        rationales={evidence.data === undefined ? [] : verdictRationalesOf(evidence.data.events)}
      />
    );
  }
  return (
    <section className="grid grid-cols-1 items-start gap-lg lg:grid-cols-12">
      <div className="flex min-w-0 flex-col gap-lg lg:col-span-8">
        <TranscriptPanel attemptId={attemptId} evidence={evidence} />
      </div>
      <aside aria-label="Verdict and facts" className="flex flex-col gap-lg lg:col-span-4">
        {aside}
      </aside>
    </section>
  );
}
