import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { livePlanFixture } from "@/test-support/catalog-targets/fixtures";

import { LivePlanReview } from "./LivePlanReview";
import { UsageMeter } from "./UsageMeter";

const meta = {
  title: "Luigi/Targets/LivePlanReview",
  component: LivePlanReview,
  args: { plan: livePlanFixture },
} satisfies Meta<typeof LivePlanReview>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Reversible: Story = {};
export const ReadOnlyProduction: Story = {
  args: { plan: { ...livePlanFixture, is_production: true, seeding_steps: [] } },
};
export const OverBudget: Story = {
  args: {
    plan: {
      ...livePlanFixture,
      estimate: { ...livePlanFixture.estimate, total_tokens: 260000 },
      budget: { ...livePlanFixture.budget, estimate_within_budget: false },
    },
  },
};
export const Meter: Story = {
  render: () => <UsageMeter estimatedTokens={162400} budgetTokens={200000} />,
};
