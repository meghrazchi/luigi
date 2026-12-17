"use client";

import dynamic from "next/dynamic";

import { PageFallback } from "../_shared/PageFallback";

const FindingDetailView = dynamic(
  () => import("./FindingDetailView").then((module) => module.FindingDetailView),
  {
    ssr: false,
    loading: () => (
      <PageFallback
        title="Finding"
        job="Understand one failure, see the proof and know how to fix it."
      />
    ),
  },
);

/** Finding detail (design brief 4.16): `/findings/finding/?key=KEY`. */
export default function FindingPage() {
  return <FindingDetailView />;
}
