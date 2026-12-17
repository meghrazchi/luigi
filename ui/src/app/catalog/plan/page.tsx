"use client";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { lazyPage } from "../../_shell/lazy-page";

const PlanDetailView = lazyPage(
  () => import("./PlanDetailView").then((module) => module.PlanDetailView),
  <Skeleton label="Loading the plan" className="h-64 w-full" />,
);

/** Plan detail (design `luigi_plan_detail`, brief 4.5). */
export default function PlanDetailPage() {
  return <PlanDetailView />;
}
