"use client";

import { PageFallback } from "../../_shared/PageFallback";
import { lazyPage } from "../../../_shell/lazy-page";

const TranscriptView = lazyPage(
  () => import("./TranscriptView").then((module) => module.TranscriptView),
  <PageFallback title="Transcript" job="See the proof, turn by turn." />,
);

/** Transcript and multi-turn replay of a finding: `/findings/finding/transcript/?key=KEY`. */
export default function FindingTranscriptPage() {
  return <TranscriptView />;
}
