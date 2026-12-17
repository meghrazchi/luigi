"use client";

import dynamic from "next/dynamic";

import { PageFallback } from "./_shared/PageFallback";

const FindingsListView = dynamic(
  () => import("./FindingsListView").then((module) => module.FindingsListView),
  {
    ssr: false,
    loading: () => (
      <PageFallback title="Findings" job="What got through, ordered by what to fix first." />
    ),
  },
);

/** Findings list (design brief 4.15). */
export default function FindingsPage() {
  return <FindingsListView />;
}
