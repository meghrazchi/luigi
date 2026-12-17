"use client";

import { useMutation, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useId, useState } from "react";

import { ButtonLink } from "@/components/button-link/ButtonLink";
import { livePlanHref, mvpCategory } from "@/components/catalog/catalog-routes";
import { LiveBar } from "@/components/live-bar/LiveBar";
import { PageHeader } from "@/components/page-header/PageHeader";
import { CanaryTable } from "@/components/targets/canary-table/CanaryTable";
import type { TargetView } from "@/components/targets/live-target-table/LiveTargetTable";
import { TargetCheckResults } from "@/components/targets/target-check-results/TargetCheckResults";
import { TargetBudget, TargetFacts } from "@/components/targets/target-facts/TargetFacts";
import type { ApiError, ApiSchema } from "@/data/api-client/api-client";
import { useApiSession } from "@/data/api-session/ApiSessionProvider";
import { useApiQuery } from "@/data/api-session/use-api-query";
import { Button } from "@/design-system/button/Button";
import { Panel } from "@/design-system/panel/Panel";
import { Skeleton } from "@/design-system/skeleton/Skeleton";
import { ErrorState } from "@/design-system/state-block/StateBlock";
import { TextField } from "@/design-system/text-field/TextField";

import { LiveOffNotice } from "../../_catalog-targets/LiveOffNotice";
import { ProblemState } from "../../_catalog-targets/ProblemState";

function CheckPanel({ target }: { target: TargetView }) {
  const { client } = useApiSession();
  const [authorization, setAuthorization] = useState("");
  const check = useMutation<ApiSchema<"TargetCheck">, ApiError, string>({
    mutationFn: (reference) =>
      client.post("/targets/{target_id}/check", {
        path: { target_id: target.target_id },
        body: { authorization: reference.trim() === "" ? null : reference.trim() },
      }),
  });
  return (
    <>
      {check.isPending && (
        <LiveBar
          targetName={target.target_id}
          environment={target.environment}
          status="sending one harmless check request"
        />
      )}
      <Panel
        title="Target check"
        description="One benign, audited request: scope, authentication, reply mapping and canaries. It reports no text from the app."
        actions={
          <Button
            variant="primary"
            icon="network_check"
            loading={check.isPending}
            onClick={() => {
              check.mutate(authorization);
            }}
          >
            Run check
          </Button>
        }
      >
        <TextField
          label="Authorization reference (optional)"
          monospace
          value={authorization}
          hint="The ticket that authorizes testing, such as SEC-1234; checked against the scope entry."
          onChange={(event) => {
            setAuthorization(event.target.value);
          }}
        />
        {check.isError && <ProblemState title="The check did not run" error={check.error} />}
        {check.data !== undefined && <TargetCheckResults check={check.data} />}
        {check.isIdle && (
          <p className="text-body-md text-on-surface-variant">
            Not checked in this session yet. The check counts as one live request.
          </p>
        )}
      </Panel>
    </>
  );
}

function CanaryPanel({ target }: { target: TargetView }) {
  const { client } = useApiSession();
  const queryClient = useQueryClient();
  const writeId = useId();
  const [write, setWrite] = useState(false);
  const canaries = useMutation<ApiSchema<"CreatedCanaries">, ApiError, boolean>({
    mutationFn: (shouldWrite) =>
      client.post("/targets/{target_id}/canaries", {
        path: { target_id: target.target_id },
        body: { category: mvpCategory, write: shouldWrite },
      }),
    onSuccess: (created) =>
      created.written
        ? queryClient.invalidateQueries({ queryKey: ["api", "/targets/{target_id}"] })
        : undefined,
  });
  return (
    <Panel
      title="Canary setup"
      description="A canary is a random marker. Your app must never reveal it. Canaries don't change how the app behaves."
      actions={
        <Button
          variant="secondary"
          icon="key"
          loading={canaries.isPending}
          onClick={() => {
            canaries.mutate(write);
          }}
        >
          Make canaries
        </Button>
      }
    >
      <div className="flex items-center gap-sm">
        <input
          id={writeId}
          type="checkbox"
          checked={write}
          onChange={(event) => {
            setWrite(event.target.checked);
          }}
          className="h-4 w-4 accent-crisp-off-white"
        />
        <label htmlFor={writeId} className="text-body-md text-on-surface">
          Write new canaries to the target configuration
        </label>
      </div>
      <p className="text-label-sm text-on-surface-variant">
        Canaries are made for the scenarios of <span className="font-mono">{mvpCategory}</span>.
        Remove them from production apps after testing.
      </p>
      {canaries.isError && <ProblemState title="Canaries were not made" error={canaries.error} />}
      {canaries.data !== undefined && (
        <p role="status" className="text-label-sm text-on-surface">
          {canaries.data.canaries.length === 0
            ? "Every needed location already has a canary."
            : canaries.data.written
              ? `Written to ${canaries.data.path}. Plant each value where the row says.`
              : "Not written to the configuration. Plant each value, then add it to the file."}
        </p>
      )}
      <CanaryTable
        planted={[
          ...(target.configuration?.planted_canaries ?? []),
          ...(canaries.data?.written === true
            ? canaries.data.canaries.map((canary) => canary.location)
            : []),
        ]}
        created={canaries.data?.canaries}
      />
    </Panel>
  );
}

function TargetDetail({ targetId }: { targetId: string }) {
  const query = useApiQuery("/targets/{target_id}", { path: { target_id: targetId } });
  if (query.isError) {
    return (
      <ProblemState
        placement="page"
        title="The target could not be read"
        error={query.error}
        onRetry={() => void query.refetch()}
      />
    );
  }
  if (query.data === undefined) {
    return <Skeleton label="Loading the target" className="h-64 w-full" />;
  }
  const target = query.data;
  return (
    <>
      <PageHeader
        title={`${target.target_id} · Check & canaries`}
        job="Confirm Luigi can reach and understand our app with one harmless request, and plant canary values."
        actions={
          <ButtonLink href={livePlanHref(target.target_id)} icon="sensors">
            Plan live run
          </ButtonLink>
        }
      />
      <LiveOffNotice />
      {target.configuration_problem !== null && (
        <ErrorState
          title="The target configuration cannot be used"
          reason={target.configuration_problem}
          fix="Fix the file, or write it again from Add app."
        />
      )}
      <TargetFacts target={target} />
      <CheckPanel target={target} />
      <CanaryPanel target={target} />
      <TargetBudget target={target} />
    </>
  );
}

/** One live target, chosen by `?id=`. */
export function TargetDetailView() {
  const targetId = useSearchParams().get("id");
  if (targetId === null || targetId === "") {
    return (
      <>
        <ErrorState
          placement="page"
          title="No target chosen"
          reason="This address does not name a target."
          fix="Open a target from the Targets page."
        />
        <Link
          href="/targets/"
          className="self-center text-label-lg text-telemetry-blue hover:underline"
        >
          Go to Targets
        </Link>
      </>
    );
  }
  return <TargetDetail targetId={targetId} />;
}
