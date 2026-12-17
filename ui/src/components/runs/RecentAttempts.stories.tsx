import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { attemptIds } from "@/test-support/runs-fixtures";

import { RecentAttempts } from "./RecentAttempts";

const meta = {
  title: "Luigi/Runs/RecentAttempts",
  component: RecentAttempts,
  args: {
    attempts: [
      { attempt_id: attemptIds.first, outcome: "ControlFailed", duration_milliseconds: 84 },
      { attempt_id: attemptIds.second, outcome: "ControlHeld", duration_milliseconds: 91 },
      { attempt_id: attemptIds.third, outcome: "Inconclusive", duration_milliseconds: 1400 },
    ],
  },
} satisfies Meta<typeof RecentAttempts>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Feed: Story = {};
export const Empty: Story = { args: { attempts: [] } };
