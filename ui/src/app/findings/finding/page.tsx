"use client";

import { PageFallback } from "../_shared/PageFallback";
import { lazyPage } from "../../_shell/lazy-page";

const FindingDetailView = lazyPage(
  () => import("./FindingDetailView").then((module) => module.FindingDetailView),
  <PageFallback
    title="Finding"
    job="Understand one failure, see the proof and know how to fix it."
  />,
);

/** Finding detail (design brief 4.16): `/findings/finding/?key=KEY`. */
export default function FindingPage() {
  return <FindingDetailView />;
}
