"use client";

import dynamic from "next/dynamic";

import { PageLoading } from "../../_catalog-targets/PageLoading";

const AddTargetView = dynamic(
  () => import("./AddTargetView").then((module) => module.AddTargetView),
  {
    ssr: false,
    loading: PageLoading,
  },
);

/** Add app target (design `luigi_add_app_target`, brief 4.18). */
export default function AddTargetPage() {
  return <AddTargetView />;
}
