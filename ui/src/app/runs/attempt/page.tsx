"use client";

import dynamic from "next/dynamic";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

// The page body loads on demand, so the first load stays within the budget (ADR-0014).
const AttemptContent = dynamic(
  () => import("./AttemptContent").then((module) => module.AttemptContent),
  {
    ssr: false,
    loading: () => <Skeleton label="Loading the attempt" className="h-96" />,
  },
);

/**
 * One attempt and its retry chain (design brief 4.12.2; design `luigi_attempt_detail_retry_chain`).
 */
export default function AttemptPage() {
  return <AttemptContent />;
}
