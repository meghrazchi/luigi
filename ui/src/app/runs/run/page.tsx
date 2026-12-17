"use client";

import dynamic from "next/dynamic";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

// The page body loads on demand, so the first load stays within the budget (ADR-0014).
const RunPageContent = dynamic(
  () => import("./RunPageContent").then((module) => module.RunPageContent),
  {
    ssr: false,
    loading: () => <Skeleton label="Loading the run" className="h-96" />,
  },
);

/**
 * One run (design brief 4.9 and 4.10; designs `luigi_run_in_progress`, `luigi_run_summary` and
 * their mobile layouts): the summary, or the live progress while it runs. The run ID is in the
 * query string (`/runs/run/?id=…`) because the static export has no per-ID pages.
 */
export default function RunPage() {
  return <RunPageContent />;
}
