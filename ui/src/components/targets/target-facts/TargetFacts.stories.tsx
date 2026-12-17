import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { productionTarget, stagingTarget } from "@/test-support/catalog-targets/fixtures";

import { TargetBudget, TargetFacts } from "./TargetFacts";

const meta = {
  title: "Luigi/Targets/TargetFacts",
  component: TargetFacts,
  args: { target: stagingTarget },
} satisfies Meta<typeof TargetFacts>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Configured: Story = {};
export const NotConfigured: Story = { args: { target: productionTarget } };
export const Budget: Story = { render: (args) => <TargetBudget {...args} /> };
