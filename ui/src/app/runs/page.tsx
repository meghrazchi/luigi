"use client";

import dynamic from "next/dynamic";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

// The page body loads on demand, so the first load stays within the budget (ADR-0014).
const RunsListContent = dynamic(
  () => import("./RunsListContent").then((module) => module.RunsListContent),
  {
    ssr: false,
    loading: () => <Skeleton label="Loading the runs" className="h-96" />,
  },
);

/**
 * Runs list (design brief 4.11; designs `luigi_runs_list`, `luigi_runs_mobile`).
 */
export default function RunsPage() {
  return <RunsListContent />;
}
