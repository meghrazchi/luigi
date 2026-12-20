import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { attemptDetail, attemptIds } from "@/test-support/runs-fixtures";

import { RetryChain } from "./RetryChain";

const meta = {
  title: "Luigi/Runs/RetryChain",
  component: RetryChain,
  args: { chain: attemptDetail.retry_chain, currentAttemptId: attemptIds.first },
} satisfies Meta<typeof RetryChain>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Retried: Story = {};
export const NotRetried: Story = { args: { chain: attemptDetail.retry_chain.slice(2) } };
