"use client";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { lazyPage } from "./_shell/lazy-page";

// The view loads on demand so the page's first load stays within the 200 KB budget.
const OverviewScreen = lazyPage(
  () => import("./_overview/OverviewScreen").then((module) => module.OverviewScreen),
  <Skeleton label="Loading the overview" className="h-96 w-full" />,
);

/** Overview (design brief 4.3). */
export default function OverviewPage() {
  return <OverviewScreen />;
}
