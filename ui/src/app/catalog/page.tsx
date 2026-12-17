"use client";

import dynamic from "next/dynamic";

import { PageLoading } from "../_catalog-targets/PageLoading";

const CatalogView = dynamic(() => import("./CatalogView").then((module) => module.CatalogView), {
  ssr: false,
  loading: PageLoading,
});

/** Catalog (design `luigi_catalog_targets`, brief 4.4). */
export default function CatalogPage() {
  return <CatalogView />;
}
