"use client";

import { PageFallback } from "../_shared/PageFallback";
import { lazyPage } from "../../_shell/lazy-page";

const EvidenceView = lazyPage(
  () => import("./EvidenceView").then((module) => module.EvidenceView),
  <PageFallback
    title="Evidence"
    job="What one attempt captured, with content hashes to check it was not changed."
  />,
);

/** Evidence of one attempt: `/findings/evidence/?attempt=ID`. */
export default function EvidencePage() {
  return <EvidenceView />;
}
