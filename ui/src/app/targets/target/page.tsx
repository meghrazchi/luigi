"use client";

import dynamic from "next/dynamic";

import { PageLoading } from "../../_catalog-targets/PageLoading";

const TargetDetailView = dynamic(
  () => import("./TargetDetailView").then((module) => module.TargetDetailView),
  {
    ssr: false,
    loading: PageLoading,
  },
);

/** Target check, canaries, budget and limits (designs `luigi_target_check_canaries`, `luigi_token_budget_rate_limits`). */
export default function TargetDetailPage() {
  return <TargetDetailView />;
}
