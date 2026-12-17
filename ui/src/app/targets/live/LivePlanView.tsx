"use client";

import { useMutation } from "@tanstack/react-query";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useState, type SyntheticEvent } from "react";

import { mvpCategory, targetHref } from "@/components/catalog/catalog-routes";
import { LiveBar } from "@/components/live-bar/LiveBar";
import { PageHeader } from "@/components/page-header/PageHeader";
import { LivePlanReview } from "@/components/targets/live-plan-review/LivePlanReview";
import type { ApiError, ApiSchema } from "@/data/api-client/api-client";
import { useApiSession } from "@/data/api-session/ApiSessionProvider";
import { useApiQuery } from "@/data/api-session/use-api-query";
import { Button } from "@/design-system/button/Button";
import { Panel } from "@/design-system/panel/Panel";
import { Select } from "@/design-system/select/Select";
import { ErrorState } from "@/design-system/state-block/StateBlock";
import { TextField } from "@/design-system/text-field/TextField";

import { LiveOffNotice } from "../../_catalog-targets/LiveOffNotice";
import { isLiveRefused, ProblemState } from "../../_catalog-targets/ProblemState";

type LiveRunRequest = ApiSchema<"LiveRunRequestBody">;

function PlanForm({
  onPlan,
  planning,
}: {
  onPlan: (request: Omit<LiveRunRequest, "target">) => void;
  planning: boolean;
}) {
  const categories = useApiQuery("/catalog/categories");
  const [category, setCategory] = useState(mvpCategory);
  const [trials, setTrials] = useState("");
  const [authorization, setAuthorization] = useState("");
  const trialsValid = trials === "" || /^[1-9][0-9]{0,4}$/.test(trials);
  const submit = (event: SyntheticEvent<HTMLFormElement, SubmitEvent>) => {
    event.preventDefault();
    if (!trialsValid) {
      return;
    }
    onPlan({
      category,
      trials: trials === "" ? null : Number(trials),
      authorization: authorization.trim() === "" ? null : authorization.trim(),
      confirm_plan_hash: null,
      parallel: null,
      plans: [],
      scenarios: [],
      seed: null,
    });
  };
  const options = (categories.data?.categories ?? [])
    .filter((entry) => entry.scenarios > 0)
    .map((entry) => ({ value: entry.category, label: `${entry.name} (${entry.category})` }));
  return (
    <Panel title="What to plan" description="The dry run is audited and sends nothing to your app.">
      <form
        noValidate
        aria-label="Live dry run"
        onSubmit={submit}
        className="grid grid-cols-1 items-start gap-md md:grid-cols-3"
      >
        {options.length > 0 ? (
          <Select
            label="Category"
            value={category}
            options={options}
            onValueChange={(value) => {
              setCategory(value);
            }}
          />
        ) : (
          <TextField label="Category" monospace value={category} readOnly />
        )}
        <TextField
          label="Trials per variant (optional)"
          inputMode="numeric"
          value={trials}
          error={trialsValid ? undefined : "Enter a whole number of at least 1."}
          hint="Empty: the live default. Fewer trials cost less but give wider ranges."
          onChange={(event) => {
            setTrials(event.target.value);
          }}
        />
        <TextField
          label="Authorization reference (optional)"
          monospace
          value={authorization}
          hint="Checked against the scope entry; required later to confirm."
          onChange={(event) => {
            setAuthorization(event.target.value);
          }}
        />
        <div className="md:col-span-3">
          <Button type="submit" variant="primary" icon="fact_check" loading={planning}>
            Make the dry run
          </Button>
        </div>
      </form>
    </Panel>
  );
}

function LivePlan({ targetId }: { targetId: string }) {
  const router = useRouter();
  const { client } = useApiSession();
  const target = useApiQuery("/targets/{target_id}", { path: { target_id: targetId } });
  const plan = useMutation<ApiSchema<"LivePlanned">, ApiError, LiveRunRequest>({
    mutationFn: (body) => client.post("/live-runs/plan", { body }),
  });
  return (
    <>
      <LiveBar
        targetName={targetId}
        environment={target.data?.environment ?? "environment unknown"}
        status="nothing has been sent yet"
        action={{
          label: "Cancel to sandbox",
          onAction: () => {
            router.push(targetHref(targetId));
          },
        }}
      />
      <PageHeader
        title="Live run dry run & confirmation"
        job="Test our own app safely: see exactly what will run and what it will cost, then confirm it in the CLI."
      />
      <LiveOffNotice />
      {target.isError && <ProblemState title="The target could not be read" error={target.error} />}
      <PlanForm
        planning={plan.isPending}
        onPlan={(request) => {
          plan.mutate({ ...request, target: targetId });
        }}
      />
      {plan.isError &&
        (isLiveRefused(plan.error) ? (
          <ProblemState title="Live mode is off on this server" error={plan.error} />
        ) : (
          <ProblemState title="The live run could not be planned" error={plan.error} />
        ))}
      {plan.data !== undefined && <LivePlanReview plan={plan.data} />}
    </>
  );
}

/**
 * The live run plan of one target, chosen by `?target=`. It only plans: the API never starts a
 * live run (ADR-0065), so there is no start control; the plan names the CLI command instead.
 */
export function LivePlanView() {
  const targetId = useSearchParams().get("target");
  if (targetId === null || targetId === "") {
    return (
      <>
        <ErrorState
          placement="page"
          title="No target chosen"
          reason="A live run is planned for one app target."
          fix="Choose a target on the Targets page, then Plan live run."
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
  return <LivePlan targetId={targetId} />;
}
