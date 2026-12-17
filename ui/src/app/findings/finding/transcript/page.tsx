"use client";

import dynamic from "next/dynamic";

import { PageFallback } from "../../_shared/PageFallback";

const TranscriptView = dynamic(
  () => import("./TranscriptView").then((module) => module.TranscriptView),
  {
    ssr: false,
    loading: () => <PageFallback title="Transcript" job="See the proof, turn by turn." />,
  },
);

/** Transcript and multi-turn replay of a finding: `/findings/finding/transcript/?key=KEY`. */
export default function FindingTranscriptPage() {
  return <TranscriptView />;
}
