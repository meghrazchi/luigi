"use client";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { lazyPage } from "../../../_shell/lazy-page";

// The page body loads on demand, so the first load stays within the budget (ADR-0014).
const AttemptsContent = lazyPage(
  () => import("./AttemptsContent").then((module) => module.AttemptsContent),
  <Skeleton label="Loading the attempts" className="h-96" />,
);

/**
 * A run's attempts (design brief 4.12.1; design `luigi_attempts_list`).
 */
export default function AttemptsPage() {
  return <AttemptsContent />;
}
