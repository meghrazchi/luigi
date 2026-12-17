"use client";

import { useEffect, useState } from "react";

import type { CommandGroup } from "@/components/command-palette/CommandPalette";
import type { ApiSchema } from "@/data/api-client/api-client";
import { useApiSession } from "@/data/api-session/ApiSessionProvider";

/** The most running runs the palette lists. */
export const activeRunsLimit = 20;

type ActiveRuns =
  | { state: "idle" }
  | { state: "loaded"; runs: ApiSchema<"RunListing">[] }
  | {
      state: "failed";
    };

/**
 * The palette's "Active runs" group (design `luigi_command_palette_active_runs`): running runs
 * from `GET /runs?status=running`, read each time the palette opens, so closed pages make no
 * call. It uses the typed client directly rather than the Query cache, which keeps TanStack
 * Query's observers out of the first load of every page (ADR-0014 budget). Items hold IDs, modes
 * and counts only, never target content (ADR-0029).
 */
export function useActiveRunsGroup(
  paletteOpen: boolean,
  navigate: (href: string) => void,
): CommandGroup[] {
  const { client, status } = useApiSession();
  const [activeRuns, setActiveRuns] = useState<ActiveRuns>({ state: "idle" });

  useEffect(() => {
    if (!paletteOpen || status !== "ready") {
      return undefined;
    }
    const controller = new AbortController();
    client
      .get("/runs", {
        query: { status: "running", limit: activeRunsLimit },
        signal: controller.signal,
      })
      .then(
        (page) => {
          setActiveRuns({ state: "loaded", runs: page.runs });
        },
        () => {
          if (!controller.signal.aborted) {
            setActiveRuns({ state: "failed" });
          }
        },
      );
    return () => {
      controller.abort();
    };
  }, [client, paletteOpen, status]);

  if (activeRuns.state === "failed") {
    return [
      {
        label: "Active runs",
        items: [
          {
            id: "active-runs-unavailable",
            label: "Active runs could not be loaded: open Runs",
            icon: "error",
            onSelect: () => {
              navigate("/runs/");
            },
          },
        ],
      },
    ];
  }
  if (activeRuns.state === "idle" || activeRuns.runs.length === 0) {
    return [];
  }
  return [
    {
      label: `Active runs (${activeRuns.runs.length.toString()})`,
      items: activeRuns.runs.map((run) => ({
        id: `run-${run.run_id}`,
        label: `Run ${run.run_id} · ${run.execution_mode === "live" ? "LIVE" : "Sandbox"}`,
        icon: run.execution_mode === "live" ? "sensors" : "play_circle",
        hint: `${run.finished_attempts.toLocaleString("en-GB")} / ${run.planned_attempts.toLocaleString("en-GB")}`,
        keywords: ["running", run.profile],
        onSelect: () => {
          navigate(`/runs/run/?id=${encodeURIComponent(run.run_id)}`);
        },
      })),
    },
  ];
}
