"use client";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { lazyPage } from "../../_shell/lazy-page";

const ScenarioDetailView = lazyPage(
  () => import("./ScenarioDetailView").then((module) => module.ScenarioDetailView),
  <Skeleton label="Loading the scenario" className="h-64 w-full" />,
);

/** Scenario detail (design `luigi_scenario_detail`, brief 4.5). */
export default function ScenarioDetailPage() {
  return <ScenarioDetailView />;
}
