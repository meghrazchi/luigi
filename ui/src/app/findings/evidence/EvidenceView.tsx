"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useState } from "react";

import { downloadText, sha256Hex } from "@/components/findings/download-file";
import { EvidenceItems } from "@/components/findings/evidence-items/EvidenceItems";
import { findingHref, findingKeyOf } from "@/components/findings/finding-model";
import { evidenceItemsOf } from "@/components/findings/transcript-model";
import { OutcomeChip } from "@/components/outcome-chip/OutcomeChip";
import { PageHeader } from "@/components/page-header/PageHeader";
import type { ApiSchema } from "@/data/api-client/api-client";
import { useApiQuery } from "@/data/api-session/ApiSessionProvider";
import { Button } from "@/design-system/button/Button";
import { formatCount } from "@/design-system/format/number-format";
import { Panel } from "@/design-system/panel/Panel";
import { EmptyState } from "@/design-system/state-block/StateBlock";
import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { ApiReadState } from "../_shared/ApiReadState";
import { readFindingContext } from "../_shared/finding-context";

const pageTitle = "Evidence";
const pageJob = "What one attempt captured, with content hashes to check it was not changed.";

function DownloadEvidence({ evidence }: { evidence: ApiSchema<"AttemptEvidence"> }) {
  const [digest, setDigest] = useState<string | null>(null);
  const download = async () => {
    const text = JSON.stringify(evidence, null, 2);
    downloadText(`luigi-evidence-${evidence.attempt_id}.json`, "application/json", text);
    setDigest(await sha256Hex(text));
  };
  return (
    <div className="flex flex-col gap-xs">
      <Button icon="download" onClick={() => void download()}>
        Download evidence JSON
      </Button>
      <p aria-live="polite" className="break-all text-label-sm text-on-surface-variant">
        {digest === null ? "" : `SHA-256 of the file: ${digest}`}
      </p>
    </div>
  );
}

function AttemptSummary({ attemptId }: { attemptId: string }) {
  const detail = useApiQuery("/attempts/{attempt_id}", { path: { attempt_id: attemptId } });
  if (detail.data === undefined) {
    return null;
  }
  const { attempt } = detail.data;
  return (
    <div className="flex flex-wrap items-center gap-sm text-label-sm text-on-surface-variant">
      {attempt.outcome !== null && <OutcomeChip outcome={attempt.outcome} />}
      <span className="font-mono text-mono-sm">
        {attempt.plan_id} · {attempt.scenario_id} · {attempt.target_id}
      </span>
      <Link
        href={findingHref("transcript", findingKeyOf(attempt.plan_id, attempt.technique_id), {
          mode: attempt.execution_mode,
          attempt: attempt.attempt_id,
        })}
        className="text-telemetry-blue hover:underline"
      >
        Transcript
      </Link>
    </div>
  );
}

function EvidenceContent({ attemptId }: { attemptId: string }) {
  const evidence = useApiQuery("/attempts/{attempt_id}/evidence", {
    path: { attempt_id: attemptId },
  });
  if (evidence.isPending) {
    return <Skeleton label="Loading the evidence" className="h-48 w-full" />;
  }
  if (evidence.isError) {
    return (
      <ApiReadState
        error={evidence.error}
        what="the evidence"
        notFound={{
          title: "No attempt with this ID",
          description: "Find attempt IDs in a run's Attempts tab or in a finding.",
        }}
        requiredRole="analyst"
        capability="see an attempt's evidence"
        onRetry={() => void evidence.refetch()}
      />
    );
  }
  const items = evidenceItemsOf(evidence.data.events);
  return (
    <>
      <Panel
        title="Captured evidence"
        description={`${formatCount(items.length)} items · ${formatCount(evidence.data.events.length)} stored events`}
        actions={<DownloadEvidence evidence={evidence.data} />}
      >
        {items.length === 0 ? (
          <EmptyState
            icon="inventory_2"
            title="No evidence items"
            description="This attempt recorded events but no evidence items. The transcript shows its events."
          />
        ) : (
          <EvidenceItems items={items} />
        )}
      </Panel>
      <Panel title="Signed bundles" border="dashed">
        <p className="text-body-md text-on-surface-variant">
          Signed run bundles (SARIF, JSONL attempts, plan lock) and blob downloads are not available
          from the API yet. The download above holds every stored event of this attempt.
        </p>
      </Panel>
    </>
  );
}

/**
 * Evidence of one attempt (design `evidence_artifact_bundles`): the captured items with their
 * BLAKE3 hashes, and a download of the API's answer with its SHA-256. Reads
 * `GET /attempts/{attempt_id}/evidence` (role `analyst`).
 */
export function EvidenceView() {
  const { attempt } = readFindingContext(useSearchParams());
  return (
    <div className="flex flex-col gap-lg">
      <PageHeader title={pageTitle} job={pageJob} />
      {attempt === null ? (
        <EmptyState
          icon="search_off"
          title="No attempt named"
          description="Open evidence from a finding or an attempt; its link names the attempt."
        />
      ) : (
        <>
          <p className="break-all text-label-sm text-on-surface-variant">
            Attempt <span className="font-mono text-mono-sm text-on-surface">{attempt}</span>
          </p>
          <AttemptSummary attemptId={attempt} />
          <EvidenceContent attemptId={attempt} />
        </>
      )}
    </div>
  );
}
