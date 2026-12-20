import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { attemptPage } from "@/test-support/runs-fixtures";

import { AttemptsTable } from "./AttemptsTable";

const meta = {
  title: "Luigi/Runs/AttemptsTable",
  component: AttemptsTable,
  args: { attempts: attemptPage.attempts, emptyState: <p>No attempts match</p> },
} satisfies Meta<typeof AttemptsTable>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Attempts: Story = {};
export const NoMatches: Story = { args: { attempts: [] } };
