"use client";

import dynamic from "next/dynamic";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

// The view loads on demand so the page's first load stays within the 200 KB budget.
const StatsExplorer = dynamic(
  () => import("./StatsExplorer").then((module) => module.StatsExplorer),
  {
    ssr: false,
    loading: () => <Skeleton label="Loading the stats" className="h-96 w-full" />,
  },
);

/** Results: stats explorer (design brief 4.13). */
export default function StatsPage() {
  return <StatsExplorer />;
}
