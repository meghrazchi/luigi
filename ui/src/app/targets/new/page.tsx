"use client";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { lazyPage } from "../../_shell/lazy-page";

const AddTargetView = lazyPage(
  () => import("./AddTargetView").then((module) => module.AddTargetView),
  <Skeleton label="Loading Add app target" className="h-64 w-full" />,
);

/** Add app target (design `luigi_add_app_target`, brief 4.18). */
export default function AddTargetPage() {
  return <AddTargetView />;
}
