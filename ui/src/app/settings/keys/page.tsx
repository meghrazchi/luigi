"use client";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { lazyPage } from "../../_shell/lazy-page";

// The view loads on demand to keep the first load in budget (ADR-0014); it shows nothing
// useful before the API answers anyway.
const KeysView = lazyPage(
  () => import("./KeysView").then((module) => module.KeysView),
  <Skeleton label="Loading keys, MCP and retention" className="h-96 w-full" />,
);

/** Evidence key, MCP access and retention, read-only (design brief 4.26). */
export default function KeysPage() {
  return <KeysView />;
}
