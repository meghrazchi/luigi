"use client";

import dynamic from "next/dynamic";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

// The view loads on demand to keep the first load in budget (ADR-0014); it shows nothing
// useful before the API answers anyway.
const HelpView = dynamic(() => import("./HelpView").then((module) => module.HelpView), {
  ssr: false,
  loading: () => <Skeleton label="Loading help" className="h-96 w-full" />,
});

/** Help and glossary (design brief 4.28). */
export default function HelpPage() {
  return <HelpView />;
}
