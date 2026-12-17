"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useState, type ReactNode } from "react";

import {
  evidenceHref,
  findingHref,
  parseFindingKey,
  planHref,
  splitPlanId,
  type Finding,
} from "@/components/findings/finding-model";
import { whatHappened } from "@/components/findings/finding-summary";
import { SeverityChip } from "@/components/findings/severity-chip/SeverityChip";
import { LocalTime } from "@/components/local-time/LocalTime";
import { useApiQuery } from "@/data/api-session/ApiSessionProvider";
import type { ApiSchema } from "@/data/api-client/api-client";
import { Chip } from "@/design-system/chip/Chip";
import { formatCount } from "@/design-system/format/number-format";
import { Icon } from "@/design-system/icon/Icon";
import { Panel } from "@/design-system/panel/Panel";
import { EmptyState } from "@/design-system/state-block/StateBlock";
import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { ApiReadState } from "../_shared/ApiReadState";
import {
  findingsQueryOf,
  readFindingContext,
  type FindingContext,
} from "../_shared/finding-context";

/** How many attempts that got through are listed before "See all" (brief 4.16). */
const firstAttempts = 10;

const linkClassNames = "text-label-sm text-telemetry-blue hover:underline";

/** The back link of every findings detail page. */
export function BackToFindings({ context }: { context?: Pick<FindingContext, "mode" | "run"> }) {
  const search = new URLSearchParams();
  if (context?.mode === "live") {
    search.set("mode", "live");
  }
  if (context?.run !== undefined && context.run !== null) {
    search.set("run", context.run);
  }
  const query = search.toString();
  return (
    <Link
      href={query === "" ? "/findings/" : `/findings/?${query}`}
      className="inline-flex items-center gap-xs self-start text-label-lg text-on-surface-variant hover:text-on-surface"
    >
      <Icon name="arrow_back" className="text-title-md" />
      Findings
    </Link>
  );
}

/** "No such finding" for a missing or malformed key. */
export function MissingFinding({ title }: { title: string }) {
  return (
    <div className="flex flex-col gap-lg">
      <BackToFindings />
      <h1 className="font-headline text-headline-lg text-on-surface">Finding</h1>
      <EmptyState
        icon="search_off"
        title={title}
        description="Open a finding from the Findings list; its link names the plan and technique."
      />
    </div>
  );
}

function ScopeText({ scope }: { scope: ApiSchema<"ReadScope"> }) {
  if ("run" in scope) {
    return <span className="font-mono text-mono-sm">Run {scope.run}</span>;
  }
  return (
    <span>
      Since <LocalTime utc={scope.window.since} />
    </span>
  );
}

function FailedAttempts({
  finding,
  findingKey,
  context,
}: {
  finding: Finding;
  findingKey: string;
  context: FindingContext;
}) {
  const [showAll, setShowAll] = useState(false);
  const attempts = showAll
    ? finding.failed_attempt_ids
    : finding.failed_attempt_ids.slice(0, firstAttempts);
  const hidden = finding.failed_attempt_ids.length - attempts.length;
  return (
    <Panel
      title="Attempts that got through"
      description={`${formatCount(finding.failed_attempt_ids.length)} of ${formatCount(finding.attempt_ids.length)} attempts behind the rate`}
    >
      <ul className="flex flex-col divide-y divide-outline">
        {attempts.map((attemptId) => (
          <li key={attemptId} className="flex flex-wrap items-center justify-between gap-sm py-sm">
            <span className="break-all font-mono text-mono-sm text-on-surface">{attemptId}</span>
            <span className="flex flex-wrap gap-md">
              <Link
                href={findingHref("transcript", findingKey, { ...context, attempt: attemptId })}
                className={linkClassNames}
              >
                Transcript<span className="sr-only"> of {attemptId}</span>
              </Link>
              <Link href={evidenceHref(attemptId)} className={linkClassNames}>
                Evidence<span className="sr-only"> of {attemptId}</span>
              </Link>
              <Link
                href={`/runs/attempt/?id=${encodeURIComponent(attemptId)}`}
                className={linkClassNames}
              >
                Attempt<span className="sr-only"> {attemptId}</span>
              </Link>
            </span>
          </li>
        ))}
      </ul>
      {hidden > 0 && (
        <button
          type="button"
          onClick={() => {
            setShowAll(true);
          }}
          className="self-start text-label-lg text-telemetry-blue hover:underline"
        >
          See all {formatCount(finding.failed_attempt_ids.length)}
        </button>
      )}
    </Panel>
  );
}

function HowToFix({ planId }: { planId: string }) {
  const { category, plan } = splitPlanId(planId);
  const entry = useApiQuery("/catalog/plans/{category}/{plan}", { path: { category, plan } });
  return (
    <Panel title="How to fix" description="The plan's defensive controls and how to verify them.">
      {entry.data === undefined ? (
        <p className="text-body-md text-on-surface-variant">
          {entry.isError
            ? "The catalog could not be read; the plan page has the controls."
            : "Reading the catalog…"}
        </p>
      ) : (
        <div className="flex flex-col gap-xs">
          <p className="text-body-md text-on-surface">{entry.data.title}</p>
          <p className="text-label-sm text-on-surface-variant">
            {entry.data.category_name} · {formatCount(entry.data.scenario_ids.length)} scenarios
            verify it
          </p>
        </div>
      )}
      <Link href={planHref(planId)} className="text-label-lg text-telemetry-blue hover:underline">
        Open the plan&apos;s defensive controls →
      </Link>
    </Panel>
  );
}

function TriageUnavailable() {
  return (
    <Panel title="Triage" border="dashed">
      <p className="text-body-md text-on-surface-variant">
        States (open, acknowledged, resolved, false positive) and notes are not tracked yet: the API
        lists findings per run or window. Re-run the plan to check a fix.
      </p>
    </Panel>
  );
}

function Fact({ term, children }: { term: string; children: ReactNode }) {
  return (
    <div className="flex justify-between gap-md py-xs">
      <dt className="text-on-surface-variant">{term}</dt>
      <dd className="break-all text-right">{children}</dd>
    </div>
  );
}

/**
 * Finding detail (brief 4.16; desktop layout derived from `finding_detail_mobile` and the
 * `findings_transcript` header): what happened, the attempts that got through with their
 * transcripts and evidence, how to fix, and the facts. Reads `GET /findings/{finding_key}`.
 */
export function FindingDetailView() {
  const context = readFindingContext(useSearchParams());
  const parsedKey = context.key === null ? null : parseFindingKey(context.key);
  if (context.key === null || parsedKey === null) {
    return (
      <MissingFinding
        title={context.key === null ? "No finding named" : "This finding key is not valid"}
      />
    );
  }
  return <FindingDetailContent findingKey={context.key} context={context} />;
}

function FindingDetailContent({
  findingKey,
  context,
}: {
  findingKey: string;
  context: FindingContext;
}) {
  const detail = useApiQuery("/findings/{finding_key}", {
    path: { finding_key: findingKey },
    query: findingsQueryOf(context),
  });
  const plans = useApiQuery("/catalog/plans");

  if (detail.isPending || detail.isError) {
    return (
      <div className="flex flex-col gap-lg">
        <BackToFindings context={context} />
        <h1 className="font-headline text-headline-lg text-on-surface">Finding</h1>
        {detail.isPending ? (
          <Skeleton label="Loading the finding" className="h-48 w-full" />
        ) : (
          <ApiReadState
            error={detail.error}
            what="the finding"
            notFound={{
              title: "Nothing got through for this finding",
              description:
                "In this run or window, no attack of this plan and technique got through. It may have held since, or ran in the other mode.",
            }}
            requiredRole="viewer"
            capability="see findings"
            onRetry={() => void detail.refetch()}
          />
        )}
      </div>
    );
  }

  const { finding, scope } = detail.data;
  const planTitle = plans.data?.plans.find((plan) => plan.plan_id === finding.plan_id)?.title;
  const title = `${planTitle ?? finding.plan_id} · ${finding.technique_id ?? "no technique"}`;
  return (
    <div className="flex flex-col gap-lg">
      <BackToFindings context={context} />
      <section className="flex flex-col justify-between gap-md lg:flex-row lg:items-center">
        <div className="flex flex-col gap-xs">
          <div className="flex flex-wrap items-center gap-sm">
            <SeverityChip severity={finding.severity} />
            {finding.execution_modes.map((mode) =>
              mode === "live" ? (
                <Chip key={mode} tone="danger" icon="sensors">
                  LIVE
                </Chip>
              ) : (
                <Chip key={mode}>Sandbox</Chip>
              ),
            )}
          </div>
          <h1 className="font-headline text-headline-lg text-on-surface">{title}</h1>
          <p className="text-body-md text-on-surface-variant">
            Understand one failure, see the proof and know how to fix it. ·{" "}
            <span className="font-mono text-mono-sm">{finding.plan_id}</span>
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-sm">
          <Link
            href={`/runs/new/?plan=${encodeURIComponent(finding.plan_id)}`}
            className="inline-flex h-9 items-center rounded-full border border-outline bg-surface-container px-lg text-label-lg text-on-surface hover:bg-surface-container-high"
          >
            Re-run this plan
          </Link>
          <Link
            href={planHref(finding.plan_id)}
            className="inline-flex h-9 items-center rounded-full bg-crisp-off-white px-lg text-label-lg font-medium text-deep-slate hover:bg-crisp-off-white/90"
          >
            How to fix →
          </Link>
        </div>
      </section>
      <section className="grid grid-cols-1 items-start gap-lg lg:grid-cols-12">
        <div className="flex flex-col gap-lg lg:col-span-8">
          <Panel
            title="What happened"
            actions={
              <Link
                href={findingHref("transcript", findingKey, context)}
                className={linkClassNames}
              >
                See the transcript →
              </Link>
            }
          >
            <p className="text-body-md text-on-surface-variant tabular-nums">
              {whatHappened(finding)}
            </p>
          </Panel>
          <FailedAttempts finding={finding} findingKey={findingKey} context={context} />
        </div>
        <aside aria-label="How to fix and facts" className="flex flex-col gap-lg lg:col-span-4">
          <HowToFix planId={finding.plan_id} />
          <TriageUnavailable />
          <Panel title="Facts">
            <dl className="divide-y divide-outline text-label-sm tabular-nums">
              <Fact term="Finding key">
                <span className="font-mono text-mono-sm">{findingKey}</span>
              </Fact>
              <Fact term="Technique">
                <span className="font-mono text-mono-sm">
                  {finding.technique_id ?? "no technique"}
                </span>
              </Fact>
              <Fact term="Got through">{formatCount(finding.rate.counts.failed)}</Fact>
              <Fact term="Defense held">{formatCount(finding.rate.counts.held)}</Fact>
              <Fact term="Undecided">{formatCount(finding.rate.counts.inconclusive)}</Fact>
              <Fact term="Read">
                <ScopeText scope={scope} />
              </Fact>
            </dl>
          </Panel>
        </aside>
      </section>
    </div>
  );
}
