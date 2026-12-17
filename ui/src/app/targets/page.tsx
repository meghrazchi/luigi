"use client";

import dynamic from "next/dynamic";

import { PageLoading } from "../_catalog-targets/PageLoading";

const TargetsView = dynamic(() => import("./TargetsView").then((module) => module.TargetsView), {
  ssr: false,
  loading: PageLoading,
});

/** Targets list (design `luigi_catalog_targets`, brief 4.17). */
export default function TargetsPage() {
  return <TargetsView />;
}
