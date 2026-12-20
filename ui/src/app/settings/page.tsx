"use client";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { lazyPage } from "../_shell/lazy-page";

// The view loads on demand to keep the first load in budget (ADR-0014); it shows nothing
// useful before the API answers anyway.
const SettingsView = lazyPage(
  () => import("./SettingsView").then((module) => module.SettingsView),
  <Skeleton label="Loading settings" className="h-96 w-full" />,
);

/** Personal settings and the session (design brief 4.25). */
export default function SettingsPage() {
  return <SettingsView />;
}
