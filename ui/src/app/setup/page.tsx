"use client";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { lazyPage } from "../_shell/lazy-page";

// The view loads on demand to keep the first load in budget (ADR-0014); it shows nothing
// useful before the API answers anyway.
const SetupView = lazyPage(
  () => import("./SetupView").then((module) => module.SetupView),
  <Skeleton label="Loading setup" className="h-96 w-full" />,
);

/** The first-run setup wizard (design brief 4.1). */
export default function SetupPage() {
  return <SetupView />;
}
