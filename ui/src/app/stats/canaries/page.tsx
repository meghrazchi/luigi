"use client";

import dynamic from "next/dynamic";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

// The view loads on demand so the page's first load stays within the 200 KB budget.
const CanaryMonitor = dynamic(
  () => import("./CanaryMonitor").then((module) => module.CanaryMonitor),
  {
    ssr: false,
    loading: () => <Skeleton label="Loading the canary monitor" className="h-96 w-full" />,
  },
);

/** Results: canary and false refusal monitor. */
export default function CanaryMonitorPage() {
  return <CanaryMonitor />;
}
