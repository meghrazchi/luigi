"use client";

import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useRouter, useSearchParams } from "next/navigation";
import { useId, useState, type ReactNode } from "react";

import { PageHeader } from "@/components/page-header/PageHeader";
import { FilterSelect } from "@/components/runs/FilterSelect";
import { PlanChecklist } from "@/components/runs/PlanChecklist";
import { PlanSummaryCard } from "@/components/runs/PlanSummaryCard";
import { runHref } from "@/components/runs/RunsTable";
import { SegmentedControl } from "@/components/runs/SegmentedControl";
import { defaultModel, modelLabel, type RunModel } from "@/components/runs/run-model";
import { backendLabel } from "@/components/runs/sandbox-backend";
import type { ApiError, ApiSchema } from "@/data/api-client/api-client";
import { useApiSession } from "@/data/api-session/ApiSessionProvider";
import { useApiQuery } from "@/data/api-session/use-api-query";
import { Button } from "@/design-system/button/Button";
import { formatCount } from "@/design-system/format/number-format";
import { Panel } from "@/design-system/panel/Panel";
import { TextField } from "@/design-system/text-field/TextField";

import { buildRunRequest, cliCommand, defaultParallel } from "../_runs/new-run-form";
import { QueryView, describeApiError } from "../_runs/query-view";
import { useApiMutation } from "../_runs/use-api-mutation";
import { useHasRole } from "../_runs/use-has-role";

/** The category the MVP tests (ADR-0044). */
const defaultCategory = "21-ai-ml-llm";

/** The models New run offers, in the order of `luigi run --model mock|local`. */
const modelOptions: { value: RunModel; label: string }[] = [
  { value: "mock", label: modelLabel("mock") },
  { value: "local", label: modelLabel("local") },
];

/**
 * The model choice of step 1 (ADR-0078): the execution mode's segmented control with a visible
 * label and the requirements of the local model as its help. Sandbox only: the Live segment
 * leaves this page, and the API refuses `model` for live runs (ADR-0069 e).
 */
function ModelField({ value, onChange }: { value: RunModel; onChange: (model: RunModel) => void }) {
  const hintId = useId();
  return (
    <div className="flex flex-col gap-xs">
      <span aria-hidden="true" className="text-label-sm text-on-surface-variant">
        Model
      </span>
      <SegmentedControl<RunModel>
        label="Model"
        value={value}
        onValueChange={onChange}
        options={modelOptions}
        describedBy={hintId}
      />
      <span id={hintId} className="text-label-sm text-on-surface-variant">
        Mock is the mock LLM in each built-in app. Local is the pinned local model: it needs Linux
        with KVM and the model image (luigi doctor checks both) and runs fewer attempts at once.
      </span>
    </div>
  );
}

/** The dry run of a request, read again whenever the request changes; off while it is invalid. */
function useDryRun(request: ApiSchema<"RunRequest">, enabled: boolean) {
  const { client, status } = useApiSession();
  return useQuery<ApiSchema<"PlannedRun">, ApiError>({
    queryKey: ["api", "/runs/plan", request],
    queryFn: ({ signal }) => client.post("/runs/plan", { body: request, signal }),
    enabled: status === "ready" && enabled,
    placeholderData: keepPreviousData,
    retry: false,
  });
}

interface PlanSelection {
  category: string;
  plans: ReadonlySet<string>;
}

/** The runnable plans of a category: those with at least one valid scenario. */
function runnablePlans(
  list: ApiSchema<"PlanList"> | undefined,
): ApiSchema<"PlanEntry">[] | undefined {
  return list?.plans.filter((plan) => plan.scenario_ids.length > 0);
}

/** Every runnable plan, or only the plan named in the address when it is one of them. */
function defaultSelection(
  runnable: ApiSchema<"PlanEntry">[],
  preselectedPlan: string | null,
): ReadonlySet<string> {
  const planIds = runnable.map((plan) => plan.plan_id);
  return new Set(
    preselectedPlan !== null && planIds.includes(preselectedPlan) ? [preselectedPlan] : planIds,
  );
}

/** New run: choose what to test and how thoroughly, review the dry run, start. */
export function NewRunContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const canRun = useHasRole("runner");
  const categories = useApiQuery("/catalog/categories");
  const [category, setCategory] = useState(searchParams.get("category") ?? defaultCategory);
  const [selection, setSelection] = useState<PlanSelection | null>(null);
  const [trials, setTrials] = useState("");
  const [parallel, setParallel] = useState(defaultParallel);
  const [seed, setSeed] = useState("");
  const [model, setModel] = useState<RunModel>(defaultModel);
  const [copied, setCopied] = useState(false);
  const startRun = useApiMutation("/runs");
  const plans = useApiQuery("/catalog/plans", { query: { category } });
  const runnable = runnablePlans(plans.data);
  const selected =
    runnable === undefined
      ? undefined
      : selection?.category === category
        ? selection.plans
        : defaultSelection(runnable, searchParams.get("plan"));
  const { request, errors, valid } = buildRunRequest({
    category,
    plans: [...(selected ?? [])],
    runnablePlanCount: runnable?.length ?? 0,
    trials,
    parallel,
    seed,
    model,
  });
  const plansReady = runnable !== undefined && runnable.length > 0;
  const dryRun = useDryRun(request, plansReady && valid);

  let notice: ReactNode;
  if (runnable !== undefined && !valid) {
    notice = (
      <p className="text-body-md text-on-surface-variant">
        Fix the fields marked in steps 1 and 2 to see the dry run.
      </p>
    );
  } else if (dryRun.error !== null) {
    const { reason, fix } = describeApiError(dryRun.error);
    notice = (
      <p role="alert" className="text-body-md text-crimson-alert">
        {reason} {fix}
      </p>
    );
  }

  let startDisabledReason: string | undefined;
  if (canRun === false) {
    startDisabledReason = "You need the runner role to start runs.";
  } else if (dryRun.data === undefined || notice !== undefined || dryRun.isPlaceholderData) {
    startDisabledReason = "Starts once the dry run is ready.";
  }

  const start = () => {
    startRun.mutate(
      { body: request },
      {
        onSuccess: (started) => {
          router.push(runHref(started.run_id));
        },
      },
    );
  };

  return (
    <div className="flex flex-col gap-lg">
      <PageHeader
        title="New run"
        job="Test our defenses on Luigi's reference apps, safely."
        actions={
          <SegmentedControl<"sandbox" | "live">
            label="Execution mode"
            value="sandbox"
            onValueChange={(mode) => {
              if (mode === "live") {
                router.push("/targets/");
              }
            }}
            options={[
              { value: "sandbox", label: "Sandbox" },
              { value: "live", label: "Live" },
            ]}
          />
        }
      />
      <div className="grid grid-cols-1 items-start gap-lg lg:grid-cols-12">
        <div className="flex flex-col gap-lg lg:col-span-8">
          <Panel
            title="1. What to test"
            description="Every scenario runs with its defenses on and with them off. Each test runs against the built-in app made for it."
          >
            <QueryView
              query={categories}
              loadingLabel="Loading the categories"
              loadingClassName="h-16"
              errorTitle="The categories could not be read"
            >
              {(list) => (
                <FilterSelect
                  label="Category"
                  value={category}
                  onValueChange={(value) => {
                    setCategory(value);
                  }}
                  options={list.categories
                    .filter((entry) => entry.scenarios > 0 || entry.category === category)
                    .map((entry) => ({
                      value: entry.category,
                      label: `${entry.name} (${entry.category})`,
                    }))}
                />
              )}
            </QueryView>
            <ModelField value={model} onChange={setModel} />
            <QueryView
              query={plans}
              loadingLabel="Loading the plans"
              errorTitle="The plans could not be read"
            >
              {() =>
                runnable === undefined || selected === undefined || runnable.length === 0 ? (
                  <p className="text-body-md text-on-surface-variant">
                    This category has no runnable scenarios yet.
                  </p>
                ) : (
                  <PlanChecklist
                    plans={runnable}
                    selected={selected}
                    onToggle={(planId) => {
                      const next = new Set(selected);
                      if (!next.delete(planId)) {
                        next.add(planId);
                      }
                      setSelection({ category, plans: next });
                    }}
                    onToggleAll={() => {
                      const allSelected = runnable.every((plan) => selected.has(plan.plan_id));
                      setSelection({
                        category,
                        plans: new Set(allSelected ? [] : runnable.map((plan) => plan.plan_id)),
                      });
                    }}
                  />
                )
              }
            </QueryView>
            {errors.plans !== undefined && runnable !== undefined && runnable.length > 0 && (
              <p role="alert" className="text-label-sm text-crimson-alert">
                {errors.plans}
              </p>
            )}
          </Panel>
          <Panel title="2. How thoroughly">
            <div className="grid grid-cols-1 gap-lg sm:grid-cols-2">
              <TextField
                label="Trials per variant"
                inputMode="numeric"
                placeholder="Scenario default"
                value={trials}
                onChange={(event) => {
                  setTrials(event.target.value);
                }}
                hint="More trials give narrower ranges. Below 10 decided attempts per group, rates show “not enough data”."
                error={errors.trials}
              />
              <TextField
                label="Attempts in parallel (Advanced)"
                inputMode="numeric"
                value={parallel}
                onChange={(event) => {
                  setParallel(event.target.value);
                }}
                hint="Sandbox targets have no price, so there is no token or cost budget."
                error={errors.parallel}
              />
              <TextField
                label="Seed (Advanced)"
                monospace
                placeholder="A new seed is drawn"
                value={seed}
                onChange={(event) => {
                  setSeed(event.target.value);
                }}
                hint="Repeat the exact order of an earlier run."
                error={errors.seed}
              />
            </div>
          </Panel>
          <Panel
            title="3. Review (dry run)"
            actions={
              dryRun.data === undefined ? undefined : (
                <span
                  className="font-mono text-mono-sm text-on-surface-variant"
                  title={dryRun.data.plan_hash}
                >
                  {dryRun.data.plan_hash.slice(0, 19)}…
                </span>
              )
            }
          >
            <p className="text-body-md text-on-surface-variant">
              Nothing has run yet. This is exactly what will run
              {dryRun.data === undefined
                ? "."
                : `: ${backendLabel(dryRun.data.sandbox_backend)}, model ${modelLabel(dryRun.data.model)}.`}
            </p>
            {dryRun.data !== undefined && (
              <ul
                aria-label="Scenarios in the dry run"
                className="flex flex-col divide-y divide-outline text-label-sm"
              >
                {dryRun.data.scenarios.map((scenario) => (
                  <li key={scenario.scenario_id} className="flex justify-between gap-md py-xs">
                    <span className="font-mono text-mono-sm">{scenario.scenario_id}</span>
                    <span className="tabular-nums text-on-surface-variant">
                      {formatCount(scenario.attempts)} attempts
                    </span>
                  </li>
                ))}
              </ul>
            )}
            {valid && (
              <div className="flex flex-wrap items-center gap-sm">
                <Button
                  icon="content_copy"
                  onClick={() => {
                    void navigator.clipboard.writeText(cliCommand(request)).then(() => {
                      setCopied(true);
                    });
                  }}
                >
                  Copy as CLI command
                </Button>
                <span aria-live="polite" className="text-label-sm text-on-surface-variant">
                  {copied ? "Copied" : ""}
                </span>
              </div>
            )}
            {startRun.error !== null && (
              <p role="alert" className="text-body-md text-crimson-alert">
                The run did not start. {describeApiError(startRun.error).reason}{" "}
                {describeApiError(startRun.error).fix}
              </p>
            )}
          </Panel>
        </div>
        <div className="lg:col-span-4">
          <PlanSummaryCard
            plan={dryRun.data}
            notice={notice}
            onStart={start}
            starting={startRun.isPending}
            startDisabledReason={startDisabledReason}
          />
        </div>
      </div>
    </div>
  );
}
