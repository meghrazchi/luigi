"use client";

import dynamic from "next/dynamic";

import { PageLoading } from "../../_catalog-targets/PageLoading";

const ScenarioDetailView = dynamic(
  () => import("./ScenarioDetailView").then((module) => module.ScenarioDetailView),
  {
    ssr: false,
    loading: PageLoading,
  },
);

/** Scenario detail (design `luigi_scenario_detail`, brief 4.5). */
export default function ScenarioDetailPage() {
  return <ScenarioDetailView />;
}
