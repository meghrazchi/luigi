"use client";

import dynamic from "next/dynamic";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

// The view loads on demand to keep the first load in budget (ADR-0014); it shows nothing
// useful before the API answers anyway.
const SettingsView = dynamic(() => import("./SettingsView").then((module) => module.SettingsView), {
  ssr: false,
  loading: () => <Skeleton label="Loading settings" className="h-96 w-full" />,
});

/** Personal settings and the session (design brief 4.25). */
export default function SettingsPage() {
  return <SettingsView />;
}
