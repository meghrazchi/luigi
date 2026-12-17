"use client";

import dynamic from "next/dynamic";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

// The view loads on demand to keep the first load in budget (ADR-0014); it shows nothing
// useful before the API answers anyway.
const SetupView = dynamic(() => import("./SetupView").then((module) => module.SetupView), {
  ssr: false,
  loading: () => <Skeleton label="Loading setup" className="h-96 w-full" />,
});

/** The first-run setup wizard (design brief 4.1). */
export default function SetupPage() {
  return <SetupView />;
}
