"use client";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { lazyPage } from "../../_shell/lazy-page";

// The view loads on demand so the page's first load stays within the 200 KB budget.
const CanaryMonitor = lazyPage(
  () => import("./CanaryMonitor").then((module) => module.CanaryMonitor),
  <Skeleton label="Loading the canary monitor" className="h-96 w-full" />,
);

/** Results: canary and false refusal monitor. */
export default function CanaryMonitorPage() {
  return <CanaryMonitor />;
}
