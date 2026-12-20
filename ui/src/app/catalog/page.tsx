"use client";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { lazyPage } from "../_shell/lazy-page";

const CatalogView = lazyPage(
  () => import("./CatalogView").then((module) => module.CatalogView),
  <Skeleton label="Loading the catalog" className="h-64 w-full" />,
);

/** Catalog (design `luigi_catalog_targets`, brief 4.4). */
export default function CatalogPage() {
  return <CatalogView />;
}
