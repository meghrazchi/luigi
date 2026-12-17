"use client";

import dynamic from "next/dynamic";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

// The page body loads on demand, so the first load stays within the budget (ADR-0014).
const NewRunContent = dynamic(
  () => import("./NewRunContent").then((module) => module.NewRunContent),
  {
    ssr: false,
    loading: () => <Skeleton label="Loading New run" className="h-96" />,
  },
);

/**
 * New run (design brief 4.6; designs `luigi_new_run_dry_run`, `luigi_new_run_mobile`).
 */
export default function NewRunPage() {
  return <NewRunContent />;
}
