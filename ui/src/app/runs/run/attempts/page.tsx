"use client";

import dynamic from "next/dynamic";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

// The page body loads on demand, so the first load stays within the budget (ADR-0014).
const AttemptsContent = dynamic(
  () => import("./AttemptsContent").then((module) => module.AttemptsContent),
  {
    ssr: false,
    loading: () => <Skeleton label="Loading the attempts" className="h-96" />,
  },
);

/**
 * A run's attempts (design brief 4.12.1; design `luigi_attempts_list`).
 */
export default function AttemptsPage() {
  return <AttemptsContent />;
}
