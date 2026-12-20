"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import { PageHeader } from "@/components/page-header/PageHeader";
import { ApiRate } from "@/components/runs/ApiRate";
import { ButtonLink } from "@/components/button-link/ButtonLink";
import { FilterSelect } from "@/components/runs/FilterSelect";
import { RunsTable } from "@/components/runs/RunsTable";
import { SegmentedControl } from "@/components/runs/SegmentedControl";
import type { ApiSchema } from "@/data/api-client/api-client";
import { useApiQuery } from "@/data/api-session/use-api-query";
import { Button } from "@/design-system/button/Button";
import { EmptyState } from "@/design-system/state-block/StateBlock";

import { QueryView } from "./_runs/query-view";
import { useHasRole } from "./_runs/use-has-role";

type RunListing = ApiSchema<"RunListing">;
type ModeFilter = "sandbox" | "live" | "both";
type StatusFilter = "all" | ApiSchema<"RunStatus">;

/** Runs per page (the CLI's `--limit` default). */
export const runsPageSize = 20;

const statusOptions: { value: StatusFilter; label: string }[] = [
  { value: "all", label: "All" },
  { value: "running", label: "Running" },
  { value: "completed", label: "Completed" },
  { value: "aborted", label: "Aborted" },
  { value: "interrupted", label: "Interrupted" },
];

/** The ASR of one run, from its summary; provisional while it runs. */
function RunRateCell({ run }: { run: RunListing }) {
  const summary = useApiQuery("/runs/{run_id}/summary", { path: { run_id: run.run_id } });
  if (summary.error !== null) {
    return <span className="text-on-surface-variant">Not available</span>;
  }
  if (summary.data === undefined) {
    return (
      <span className="text-on-surface-variant">
        …<span className="sr-only"> Loading the rate</span>
      </span>
    );
  }
  return (
    <ApiRate
      rate={summary.data.attack_success.overall.rate}
      provisional={run.status === "running"}
    />
  );
}

/** The Runs list: filter, page through and open runs; resume interrupted ones. */
export function RunsListContent() {
  const router = useRouter();
  const canRun = useHasRole("runner");
  const [mode, setMode] = useState<ModeFilter>("sandbox");
  const [status, setStatus] = useState<StatusFilter>("all");
  // The cursors of the pages before the current one; the last entry is the current page's cursor.
  const [cursors, setCursors] = useState<(string | null)[]>([null]);
  const cursor = cursors[cursors.length - 1] ?? null;
  const runs = useApiQuery("/runs", {
    query: {
      limit: runsPageSize,
      cursor,
      execution_mode: mode === "both" ? null : mode,
      status: status === "all" ? null : status,
    },
  });
  const isFiltered = mode !== "both" || status !== "all";
  const clearFilters = () => {
    setMode("both");
    setStatus("all");
    setCursors([null]);
  };

  return (
    <div className="flex flex-col gap-lg">
      <PageHeader
        title="Runs"
        job="Find any run, see what is running, and continue an interrupted one."
        actions={
          canRun === true ? (
            <ButtonLink href="/runs/new/" variant="primary">
              New run
            </ButtonLink>
          ) : undefined
        }
      />
      <section aria-label="Filters" className="flex flex-wrap items-end gap-sm">
        <SegmentedControl<ModeFilter>
          label="Mode"
          value={mode}
          onValueChange={(value) => {
            setMode(value);
            setCursors([null]);
          }}
          options={[
            { value: "sandbox", label: "Sandbox" },
            { value: "live", label: "Live" },
            { value: "both", label: "Both" },
          ]}
        />
        <FilterSelect<StatusFilter>
          label="Status"
          value={status}
          options={statusOptions}
          onValueChange={(value) => {
            setStatus(value);
            setCursors([null]);
          }}
        />
      </section>
      <section className="flex flex-col gap-md rounded-lg border border-outline bg-surface-container p-xl">
        <QueryView
          query={runs}
          loadingLabel="Loading the runs"
          errorTitle="The runs could not be read"
        >
          {(page) => (
            <>
              <RunsTable
                runs={page.runs}
                rateCell={(run) => <RunRateCell run={run} />}
                emptyState={
                  isFiltered ? (
                    <EmptyState
                      title="No runs match"
                      description="No stored run has this mode and status. Clear the filters to see every run."
                      action={{ label: "Clear filters", onAction: clearFilters }}
                    />
                  ) : (
                    <EmptyState
                      title="No runs yet"
                      description="Runs you start here, in the CLI or over MCP appear in this list."
                      icon="play_circle"
                      action={
                        canRun === true
                          ? {
                              label: "New run",
                              onAction: () => {
                                router.push("/runs/new/");
                              },
                            }
                          : undefined
                      }
                    />
                  )
                }
              />
              {(cursors.length > 1 || page.next_cursor !== null) && (
                <nav
                  aria-label="Pages of runs"
                  className="flex items-center justify-between gap-sm text-label-sm text-on-surface-variant"
                >
                  <span>Page {cursors.length}</span>
                  <span className="flex gap-sm">
                    <Button
                      disabled={cursors.length === 1}
                      onClick={() => {
                        setCursors((current) => current.slice(0, -1));
                      }}
                    >
                      Newer runs
                    </Button>
                    <Button
                      disabled={page.next_cursor === null}
                      onClick={() => {
                        setCursors((current) => [...current, page.next_cursor]);
                      }}
                    >
                      Older runs
                    </Button>
                  </span>
                </nav>
              )}
            </>
          )}
        </QueryView>
      </section>
    </div>
  );
}
