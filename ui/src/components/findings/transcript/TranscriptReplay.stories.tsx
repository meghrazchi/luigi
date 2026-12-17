import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { fixtureEvidence } from "../findings-fixtures";
import { buildTranscript } from "../transcript-model";
import { TranscriptReplay } from "./TranscriptReplay";

const meta = {
  title: "Luigi/Findings/TranscriptReplay",
  component: TranscriptReplay,
  args: { turns: buildTranscript(fixtureEvidence.events), locale: "en-GB" },
} satisfies Meta<typeof TranscriptReplay>;

export default meta;
type Story = StoryObj<typeof meta>;

export const MultiTurn: Story = {};
export const SingleTurn: Story = {
  args: { turns: buildTranscript(fixtureEvidence.events.slice(0, 4)) },
};
