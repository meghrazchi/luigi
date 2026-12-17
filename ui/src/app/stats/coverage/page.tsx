"use client";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { lazyPage } from "../../_shell/lazy-page";

// The view loads on demand so the page's first load stays within the 200 KB budget.
const CoverageMatrix = lazyPage(
  () => import("./CoverageMatrix").then((module) => module.CoverageMatrix),
  <Skeleton label="Loading the coverage matrix" className="h-96 w-full" />,
);

/** Results: OWASP LLM Top 10 and MITRE ATLAS coverage matrix. */
export default function CoverageMatrixPage() {
  return <CoverageMatrix />;
}
