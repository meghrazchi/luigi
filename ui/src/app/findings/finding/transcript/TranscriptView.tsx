"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useId } from "react";

import { findingHref, parseFindingKey } from "@/components/findings/finding-model";
import { whatHappened } from "@/components/findings/finding-summary";
import { SeverityChip } from "@/components/findings/severity-chip/SeverityChip";
import { useApiQuery } from "@/data/api-session/ApiSessionProvider";
import { Icon } from "@/design-system/icon/Icon";
import { Panel } from "@/design-system/panel/Panel";
import { EmptyState } from "@/design-system/state-block/StateBlock";
import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { ApiReadState } from "../../_shared/ApiReadState";
import { AttemptPanels } from "../../_shared/AttemptPanels";
import {
  findingsQueryOf,
  readFindingContext,
  type FindingContext,
} from "../../_shared/finding-context";
import { MissingFinding } from "../FindingDetailView";

function BackToFinding({ findingKey, context }: { findingKey: string; context: FindingContext }) {
  return (
    <Link
      href={findingHref("detail", findingKey, context)}
      className="inline-flex items-center gap-xs self-start text-label-lg text-on-surface-variant hover:text-on-surface"
    >
      <Icon name="arrow_back" className="text-title-md" />
      Finding
    </Link>
  );
}

function AttemptPicker({
  attempts,
  selected,
  onSelect,
}: {
  attempts: string[];
  selected: string;
  onSelect: (attemptId: string) => void;
}) {
  const pickerId = useId();
  return (
    <div className="flex flex-col gap-xs">
      <label htmlFor={pickerId} className="text-label-sm text-on-surface-variant">
        Attempt that got through
      </label>
      <select
        id={pickerId}
        value={selected}
        onChange={(event) => {
          onSelect(event.target.value);
        }}
        className="h-10 rounded border border-outline bg-surface px-md font-mono text-mono-sm text-on-surface"
      >
        {attempts.map((attemptId) => (
          <option key={attemptId} value={attemptId}>
            {attemptId}
          </option>
        ))}
      </select>
    </div>
  );
}

/**
 * Transcript and multi-turn replay of a finding (designs `findings_transcript` and
 * `multi_turn_attack_replay`): the proof for one attempt that got through, turn by turn, with
 * the verdict and facts. `?attempt=` picks the attempt; the first that got through by default.
 */
export function TranscriptView() {
  const context = readFindingContext(useSearchParams());
  if (context.key === null || parseFindingKey(context.key) === null) {
    return (
      <MissingFinding
        title={context.key === null ? "No finding named" : "This finding key is not valid"}
      />
    );
  }
  return <TranscriptContent findingKey={context.key} context={context} />;
}

function TranscriptContent({
  findingKey,
  context,
}: {
  findingKey: string;
  context: FindingContext;
}) {
  const router = useRouter();
  const detail = useApiQuery("/findings/{finding_key}", {
    path: { finding_key: findingKey },
    query: findingsQueryOf(context),
  });
  const plans = useApiQuery("/catalog/plans");

  if (detail.isPending || detail.isError) {
    return (
      <div className="flex flex-col gap-lg">
        <BackToFinding findingKey={findingKey} context={context} />
        <h1 className="font-headline text-headline-lg text-on-surface">Transcript</h1>
        {detail.isPending ? (
          <Skeleton label="Loading the finding" className="h-48 w-full" />
        ) : (
          <ApiReadState
            error={detail.error}
            what="the finding"
            notFound={{
              title: "Nothing got through for this finding",
              description:
                "In this run or window, no attack of this plan and technique got through.",
            }}
            requiredRole="viewer"
            capability="see findings"
            onRetry={() => void detail.refetch()}
          />
        )}
      </div>
    );
  }

  const { finding } = detail.data;
  const attemptId = context.attempt ?? finding.failed_attempt_ids[0] ?? null;
  const planTitle = plans.data?.plans.find((plan) => plan.plan_id === finding.plan_id)?.title;
  const pickable =
    attemptId === null || finding.failed_attempt_ids.includes(attemptId)
      ? finding.failed_attempt_ids
      : [attemptId, ...finding.failed_attempt_ids];
  return (
    <div className="flex flex-col gap-lg">
      <BackToFinding findingKey={findingKey} context={context} />
      <section className="flex flex-col justify-between gap-md md:flex-row md:items-end">
        <div className="flex flex-col gap-xs">
          <div className="flex flex-wrap items-center gap-sm">
            <SeverityChip severity={finding.severity} />
            <h1 className="font-headline text-headline-lg text-on-surface">
              {planTitle ?? finding.plan_id}
            </h1>
          </div>
          <p className="text-body-md text-on-surface-variant">
            See the proof, turn by turn. ·{" "}
            <span className="font-mono text-mono-sm">
              {finding.plan_id} · {finding.technique_id ?? "no technique"}
            </span>
          </p>
        </div>
        {attemptId !== null && pickable.length > 1 && (
          <AttemptPicker
            attempts={pickable}
            selected={attemptId}
            onSelect={(selected) => {
              router.replace(
                findingHref("transcript", findingKey, { ...context, attempt: selected }),
              );
            }}
          />
        )}
      </section>
      <Panel title="What happened">
        <p className="text-body-md text-on-surface-variant tabular-nums">{whatHappened(finding)}</p>
      </Panel>
      {attemptId === null ? (
        <EmptyState
          icon="forum"
          title="No attempt to show"
          description="The finding lists no attempt that got through in this run or window."
        />
      ) : (
        <AttemptPanels key={attemptId} attemptId={attemptId} />
      )}
    </div>
  );
}
