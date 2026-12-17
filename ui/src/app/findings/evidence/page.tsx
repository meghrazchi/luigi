"use client";

import dynamic from "next/dynamic";

import { PageFallback } from "../_shared/PageFallback";

const EvidenceView = dynamic(() => import("./EvidenceView").then((module) => module.EvidenceView), {
  ssr: false,
  loading: () => (
    <PageFallback
      title="Evidence"
      job="What one attempt captured, with content hashes to check it was not changed."
    />
  ),
});

/** Evidence of one attempt: `/findings/evidence/?attempt=ID`. */
export default function EvidencePage() {
  return <EvidenceView />;
}
