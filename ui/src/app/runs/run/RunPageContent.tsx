"use client";

import { useSearchParams } from "next/navigation";

import { useApiQuery } from "@/data/api-session/ApiSessionProvider";

import { MissingId } from "../_runs/MissingId";
import { QueryView } from "../_runs/query-view";
import { RunInProgress } from "./RunInProgress";
import { RunSummary } from "./RunSummary";

function RunById({ runId }: { runId: string }) {
  const run = useApiQuery("/runs/{run_id}", { path: { run_id: runId } });
  return (
    <QueryView
      query={run}
      loadingLabel="Loading the run"
      loadingClassName="h-96"
      errorTitle="The run could not be read"
    >
      {(listing) =>
        listing.status === "running" ? (
          <RunInProgress key={listing.run_id} run={listing} />
        ) : (
          <RunSummary run={listing} />
        )
      }
    </QueryView>
  );
}

/** Reads the run ID from the address and shows that run. */
export function RunPageContent() {
  const runId = useSearchParams().get("id");
  if (runId === null || runId === "") {
    return (
      <MissingId
        title="No run chosen"
        description="Open a run from the Runs list; its address names the run ID."
      />
    );
  }
  return <RunById runId={runId} />;
}
