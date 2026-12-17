"use client";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { lazyPage } from "../../_shell/lazy-page";

// The page body loads on demand, so the first load stays within the budget (ADR-0014).
const NewRunContent = lazyPage(
  () => import("./NewRunContent").then((module) => module.NewRunContent),
  <Skeleton label="Loading New run" className="h-96" />,
);

/**
 * New run (design brief 4.6; designs `luigi_new_run_dry_run`, `luigi_new_run_mobile`).
 */
export default function NewRunPage() {
  return <NewRunContent />;
}
