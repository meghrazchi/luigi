"use client";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { lazyPage } from "../../_shell/lazy-page";

const TargetDetailView = lazyPage(
  () => import("./TargetDetailView").then((module) => module.TargetDetailView),
  <Skeleton label="Loading the target" className="h-64 w-full" />,
);

/** Target check, canaries, budget and limits (designs `luigi_target_check_canaries`, `luigi_token_budget_rate_limits`). */
export default function TargetDetailPage() {
  return <TargetDetailView />;
}
