"use client";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { lazyPage } from "../_shell/lazy-page";

const TargetsView = lazyPage(
  () => import("./TargetsView").then((module) => module.TargetsView),
  <Skeleton label="Loading the targets" className="h-64 w-full" />,
);

/** Targets list (design `luigi_catalog_targets`, brief 4.17). */
export default function TargetsPage() {
  return <TargetsView />;
}
