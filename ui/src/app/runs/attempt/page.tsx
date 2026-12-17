"use client";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { lazyPage } from "../../_shell/lazy-page";

// The page body loads on demand, so the first load stays within the budget (ADR-0014).
const AttemptContent = lazyPage(
  () => import("./AttemptContent").then((module) => module.AttemptContent),
  <Skeleton label="Loading the attempt" className="h-96" />,
);

/**
 * One attempt and its retry chain (design brief 4.12.2; design `luigi_attempt_detail_retry_chain`).
 */
export default function AttemptPage() {
  return <AttemptContent />;
}
