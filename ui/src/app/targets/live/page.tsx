"use client";

import dynamic from "next/dynamic";

import { PageLoading } from "../../_catalog-targets/PageLoading";

const LivePlanView = dynamic(() => import("./LivePlanView").then((module) => module.LivePlanView), {
  ssr: false,
  loading: PageLoading,
});

/** Live run dry run and confirmation (designs `luigi_live_run_confirm`, `luigi_live_run_confirm_mobile`). */
export default function LivePlanPage() {
  return <LivePlanView />;
}
