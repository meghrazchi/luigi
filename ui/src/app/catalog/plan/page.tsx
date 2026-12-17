"use client";

import dynamic from "next/dynamic";

import { PageLoading } from "../../_catalog-targets/PageLoading";

const PlanDetailView = dynamic(
  () => import("./PlanDetailView").then((module) => module.PlanDetailView),
  {
    ssr: false,
    loading: PageLoading,
  },
);

/** Plan detail (design `luigi_plan_detail`, brief 4.5). */
export default function PlanDetailPage() {
  return <PlanDetailView />;
}
