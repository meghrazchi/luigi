"use client";

import dynamic from "next/dynamic";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

// The view loads on demand to keep the first load in budget (ADR-0014); it shows nothing
// useful before the API answers anyway.
const AuditLogView = dynamic(() => import("./AuditLogView").then((module) => module.AuditLogView), {
  ssr: false,
  loading: () => <Skeleton label="Loading the audit log" className="h-96 w-full" />,
});

/** The audit log (design brief 4.24); the API needs the `admin` role. */
export default function AuditLogPage() {
  return <AuditLogView />;
}
