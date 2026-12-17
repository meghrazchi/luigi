import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { planList } from "@/test-support/runs-fixtures";

import { PlanChecklist } from "./PlanChecklist";

const meta = {
  title: "Luigi/Runs/PlanChecklist",
  component: PlanChecklist,
  args: {
    plans: planList.plans.slice(0, 3),
    selected: new Set(planList.plans.slice(0, 3).map((plan) => plan.plan_id)),
    onToggle: () => undefined,
    onToggleAll: () => undefined,
  },
} satisfies Meta<typeof PlanChecklist>;

export default meta;
type Story = StoryObj<typeof meta>;

export const AllSelected: Story = {};
export const Narrowed: Story = {
  args: { selected: new Set(["21-ai-ml-llm/01-direct-prompt-injection"]) },
};
