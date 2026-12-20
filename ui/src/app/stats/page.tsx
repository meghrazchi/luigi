"use client";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { lazyPage } from "../_shell/lazy-page";

// The view loads on demand so the page's first load stays within the 200 KB budget.
const StatsExplorer = lazyPage(
  () => import("./StatsExplorer").then((module) => module.StatsExplorer),
  <Skeleton label="Loading the stats" className="h-96 w-full" />,
);

/** Results: stats explorer (design brief 4.13). */
export default function StatsPage() {
  return <StatsExplorer />;
}
