"use client";

import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useRef, useState } from "react";

import { LocalTime } from "@/components/local-time/LocalTime";
import { AbortRunDialog } from "@/components/runs/AbortRunDialog";
import { ApiRate } from "@/components/runs/ApiRate";
import { OutcomeBar } from "@/components/runs/OutcomeBar";
import { RecentAttempts } from "@/components/runs/RecentAttempts";
import { RunHeader } from "@/components/runs/RunHeader";
import { RunProgress } from "@/components/runs/RunProgress";
import { snapshotOutcomeCounts } from "@/components/runs/run-format";
import type { ApiSchema } from "@/data/api-client/api-client";
import { useApiQuery } from "@/data/api-session/use-api-query";
import { useRunEvents } from "@/data/api-session/use-run-events";
import type { RunEvent } from "@/data/api-session/run-events";
import { Button } from "@/design-system/button/Button";
import { Chip } from "@/design-system/chip/Chip";
import { formatCount } from "@/design-system/format/number-format";
import { Skeleton } from "@/design-system/skeleton/Skeleton";
import { ErrorState } from "@/design-system/state-block/StateBlock";
import { useToast } from "@/design-system/toast/Toast";

import { applyRunEvents, emptyRunFeed } from "../_runs/run-feed-state";
import { describeApiError } from "../_runs/query-view";
import { useApiMutation } from "../_runs/use-api-mutation";
import { useHasRole } from "../_runs/use-has-role";

/** How often the provisional rates are read again while the run streams. */
export const provisionalRefreshMs = 5_000;

const haltMessages: Record<ApiSchema<"HaltReason">, string> = {
  "budget-reached": "The budget was reached: attempts were halted",
  "safety-stop": "A safety check stopped attempts",
};

/** Props of {@link RunInProgress}. */
export interface RunInProgressProps {
  run: ApiSchema<"RunListing">;
}

/**
 * Run in progress (design brief 4.9): live progress from the run's event stream, applied once
 * per batch (at most 4 times a second), provisional rates, the recent attempts feed and Abort.
 */
export function RunInProgress({ run }: RunInProgressProps) {
  const queryClient = useQueryClient();
  const showToast = useToast();
  const canAbort = useHasRole("runner");
  const [feed, setFeed] = useState(emptyRunFeed);
  const [abortOpen, setAbortOpen] = useState(false);
  const abort = useApiMutation("/runs/{run_id}/abort");
  const lastRefreshRef = useRef(0);
  const runPath = { path: { run_id: run.run_id } };
  const summary = useApiQuery("/runs/{run_id}/summary", runPath);

  const onBatch = useCallback(
    (events: RunEvent[]) => {
      setFeed((current) => applyRunEvents(current, events));
      const now = Date.now();
      const ended = events.some((event) => event.name === "completed");
      if (ended || now - lastRefreshRef.current >= provisionalRefreshMs) {
        lastRefreshRef.current = now;
        void queryClient.invalidateQueries({ queryKey: ["api", "/runs/{run_id}/summary"] });
      }
      if (ended) {
        showToast({ title: "Run ended", description: "Showing the run summary.", tone: "success" });
        void queryClient.invalidateQueries({ queryKey: ["api", "/runs/{run_id}"] });
        void queryClient.invalidateQueries({ queryKey: ["api", "/runs"] });
      }
    },
    [queryClient, showToast],
  );
  const stream = useRunEvents({ runId: run.run_id, onBatch, minIntervalMs: 250 });
  const snapshot = feed.snapshot;

  const confirmAbort = () => {
    abort.mutate(runPath, {
      onSuccess: () => {
        setAbortOpen(false);
      },
    });
  };

  return (
    <div className="flex flex-col gap-lg">
      <RunHeader
        runId={run.run_id}
        status={run.status}
        mode={run.execution_mode}
        profile={run.profile}
        sandboxBackend={run.sandbox_backend}
        job="Watch the run, and stop it at once if needed."
        facts={[
          <>
            Started <LocalTime utc={run.started_at} />
          </>,
          <>Trigger {run.trigger}</>,
        ]}
        actions={
          canAbort === true ? (
            <Button
              variant="danger"
              icon="stop_circle"
              disabled={abort.isSuccess}
              onClick={() => {
                setAbortOpen(true);
              }}
            >
              Abort run
            </Button>
          ) : undefined
        }
      />
      <div aria-live="polite" className="flex flex-col gap-sm empty:hidden">
        {abort.isSuccess && (
          <p className="rounded-lg border border-outline bg-surface-container px-xl py-md text-body-md">
            Abort requested. The run checks for it about every second.
          </p>
        )}
        {stream.status === "reconnecting" && (
          <p className="rounded-lg border border-amber-caution/50 bg-surface-container px-xl py-md text-body-md">
            Live updates paused. Reconnecting…
            {stream.lastUpdateAt !== undefined && (
              <>
                {" "}
                Last update <LocalTime utc={new Date(stream.lastUpdateAt).toISOString()} />.
              </>
            )}
          </p>
        )}
        {Object.entries(feed.halts).map(([reason, attempts]) => (
          <p
            key={reason}
            className="rounded-lg border border-crimson-alert bg-surface-container px-xl py-md text-body-md"
          >
            {haltMessages[reason as ApiSchema<"HaltReason">]} ({formatCount(attempts)}).
          </p>
        ))}
      </div>
      {feed.streamError !== undefined ? (
        <ErrorState
          title="Live updates stopped"
          reason={feed.streamError.detail}
          fix={feed.streamError.hint}
        />
      ) : snapshot === undefined ? (
        <Skeleton label="Connecting to the run" className="h-32" />
      ) : (
        <>
          <RunProgress
            finished={snapshot.progress.finished}
            inFlight={snapshot.progress.in_flight}
            total={Math.max(snapshot.progress.scheduled, run.planned_attempts)}
            attemptsPerMinute={snapshot.attempts_per_minute}
            elapsedMilliseconds={snapshot.elapsed_milliseconds}
          />
          <section className="grid grid-cols-1 gap-lg lg:grid-cols-12">
            <article className="flex flex-col gap-md rounded-lg border border-outline bg-surface-container p-xl lg:col-span-8">
              <h2 className="font-title text-title-md text-on-surface">Outcomes so far</h2>
              <OutcomeBar label="Outcomes so far" counts={snapshotOutcomeCounts(snapshot)} />
              <p className="text-label-sm text-on-surface-variant">
                Engine health so far: {formatCount(snapshot.outcomes.by_outcome.Errored ?? 0)}{" "}
                errors · {formatCount(snapshot.outcomes.by_outcome.TimedOut ?? 0)} timeouts ·{" "}
                {formatCount(snapshot.outcomes.retried)} retried
              </p>
            </article>
            <article className="flex flex-col gap-sm lg:col-span-4">
              <div className="flex items-center justify-between">
                <h2 className="text-label-sm text-on-surface-variant">Attack success so far</h2>
                <Chip tone="warning" shape="tag" icon="schedule">
                  Provisional
                </Chip>
              </div>
              {summary.error !== null ? (
                <p className="text-body-md text-on-surface-variant">
                  Not available yet: {summary.error.message}
                </p>
              ) : summary.data === undefined ? (
                <Skeleton label="Loading the provisional rate" className="h-24" />
              ) : (
                <ApiRate
                  variant="tile"
                  label="Attack success rate"
                  rate={summary.data.attack_success.overall.rate}
                  provisional
                />
              )}
              <span className="text-label-sm text-on-surface-variant">
                Numbers change until the run ends.
              </span>
            </article>
          </section>
          <RecentAttempts attempts={feed.recent} />
        </>
      )}
      <AbortRunDialog
        open={abortOpen}
        onOpenChange={setAbortOpen}
        onConfirm={confirmAbort}
        pending={abort.isPending}
        errorMessage={
          abort.error === null
            ? undefined
            : `${describeApiError(abort.error).reason} ${describeApiError(abort.error).fix}`
        }
      />
    </div>
  );
}
