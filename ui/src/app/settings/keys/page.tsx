"use client";

import dynamic from "next/dynamic";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

// The view loads on demand to keep the first load in budget (ADR-0014); it shows nothing
// useful before the API answers anyway.
const KeysView = dynamic(() => import("./KeysView").then((module) => module.KeysView), {
  ssr: false,
  loading: () => <Skeleton label="Loading keys, MCP and retention" className="h-96 w-full" />,
});

/** Evidence key, MCP access and retention, read-only (design brief 4.26). */
export default function KeysPage() {
  return <KeysView />;
}
