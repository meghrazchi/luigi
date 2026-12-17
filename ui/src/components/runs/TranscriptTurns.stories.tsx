import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { attemptEvidence } from "@/test-support/runs-fixtures";

import { TranscriptTurns } from "./TranscriptTurns";

const meta = {
  title: "Luigi/Runs/TranscriptTurns",
  component: TranscriptTurns,
  args: { events: attemptEvidence.events },
} satisfies Meta<typeof TranscriptTurns>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Conversation: Story = {};
export const NoTurns: Story = { args: { events: [] } };
