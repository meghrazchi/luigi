"use client";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { lazyPage } from "../../_shell/lazy-page";

// The page body loads on demand, so the first load stays within the budget (ADR-0014).
const CompareContent = lazyPage(
  () => import("./CompareContent").then((module) => module.CompareContent),
  <Skeleton label="Loading Compare runs" className="h-96" />,
);

/**
 * Compare runs (design brief 4.14; designs `luigi_compare_runs`, `luigi_compare_runs_mobile`).
 */
export default function ComparePage() {
  return <CompareContent />;
}
