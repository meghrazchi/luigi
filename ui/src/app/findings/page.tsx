"use client";

import { PageFallback } from "./_shared/PageFallback";
import { lazyPage } from "../_shell/lazy-page";

const FindingsListView = lazyPage(
  () => import("./FindingsListView").then((module) => module.FindingsListView),
  <PageFallback title="Findings" job="What got through, ordered by what to fix first." />,
);

/** Findings list (design brief 4.15). */
export default function FindingsPage() {
  return <FindingsListView />;
}
