"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import { runHref } from "@/components/runs/RunsTable";
import { useQueryClient } from "@tanstack/react-query";
import { Button } from "@/design-system/button/Button";
import { formatCount } from "@/design-system/format/number-format";
import { Panel } from "@/design-system/panel/Panel";
import { TextField } from "@/design-system/text-field/TextField";

import { defaultParallel } from "../_runs/new-run-form";
import { describeApiError } from "../_runs/query-view";
import { useApiMutation } from "../_runs/use-api-mutation";

/**
 * The resume flow of design brief 4.11 for an interrupted sandbox run: a dry run first ("Keep N
 * finished attempts, run M again"), then "Resume run". Refusals show the engine's message.
 */
export function ResumePanel({ runId }: { runId: string }) {
  const router = useRouter();
  const queryClient = useQueryClient();
  const [parallel, setParallel] = useState(defaultParallel);
  const plan = useApiMutation("/runs/{run_id}/resume/plan");
  const resume = useApiMutation("/runs/{run_id}/resume");
  const parallelValue = /^\d+$/.test(parallel.trim()) ? Number(parallel.trim()) : 0;
  const parallelError = parallelValue >= 1 ? undefined : "Enter a whole number of 1 or more.";
  const request = { path: { run_id: runId }, body: { parallel: parallelValue } };
  const failure = plan.error ?? resume.error;

  return (
    <Panel
      title="Resume this run"
      description="Attempts that did not finish run again as new attempts; finished attempts are kept and never run again."
    >
      <div className="flex flex-wrap items-end gap-md">
        <div className="w-56">
          <TextField
            label="Attempts in parallel"
            inputMode="numeric"
            value={parallel}
            onChange={(event) => {
              setParallel(event.target.value);
              plan.reset();
            }}
            error={parallelError}
          />
        </div>
        <Button
          disabled={parallelError !== undefined}
          loading={plan.isPending}
          onClick={() => {
            plan.mutate(request);
          }}
        >
          Show what resuming does
        </Button>
      </div>
      {plan.data !== undefined && (
        <div className="flex flex-col gap-sm">
          <p className="text-body-md text-on-surface">
            Keep {formatCount(plan.data.kept_attempts)} finished attempts, run{" "}
            {formatCount(plan.data.requeued_attempts)} attempts again,{" "}
            {formatCount(plan.data.parallel_attempts)} at once, over{" "}
            {formatCount(plan.data.scenarios.length)} scenarios.
          </p>
          <div>
            <Button
              variant="primary"
              icon="play_arrow"
              loading={resume.isPending}
              onClick={() => {
                resume.mutate(request, {
                  onSuccess: (started) => {
                    void queryClient.invalidateQueries({ queryKey: ["api"] });
                    router.push(runHref(started.run_id));
                  },
                });
              }}
            >
              Resume run
            </Button>
          </div>
        </div>
      )}
      {failure !== null && (
        <p role="alert" className="text-body-md text-crimson-alert">
          {describeApiError(failure).reason} {describeApiError(failure).fix}
        </p>
      )}
    </Panel>
  );
}
