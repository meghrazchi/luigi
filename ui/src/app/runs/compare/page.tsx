"use client";

import dynamic from "next/dynamic";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

// The page body loads on demand, so the first load stays within the budget (ADR-0014).
const CompareContent = dynamic(
  () => import("./CompareContent").then((module) => module.CompareContent),
  {
    ssr: false,
    loading: () => <Skeleton label="Loading Compare runs" className="h-96" />,
  },
);

/**
 * Compare runs (design brief 4.14; designs `luigi_compare_runs`, `luigi_compare_runs_mobile`).
 */
export default function ComparePage() {
  return <CompareContent />;
}
