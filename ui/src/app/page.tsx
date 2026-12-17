"use client";

import dynamic from "next/dynamic";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

// The view loads on demand so the page's first load stays within the 200 KB budget.
const OverviewScreen = dynamic(
  () => import("./_overview/OverviewScreen").then((module) => module.OverviewScreen),
  {
    ssr: false,
    loading: () => <Skeleton label="Loading the overview" className="h-96 w-full" />,
  },
);

/** Overview (design brief 4.3). */
export default function OverviewPage() {
  return <OverviewScreen />;
}
