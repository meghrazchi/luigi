"use client";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { lazyPage } from "../../_shell/lazy-page";

const LivePlanView = lazyPage(
  () => import("./LivePlanView").then((module) => module.LivePlanView),
  <Skeleton label="Loading the live run plan" className="h-64 w-full" />,
);

/** Live run dry run and confirmation (designs `luigi_live_run_confirm`, `luigi_live_run_confirm_mobile`). */
export default function LivePlanPage() {
  return <LivePlanView />;
}
