import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { EmptyState } from "@/design-system/state-block/StateBlock";
import {
  directInjectionPlan,
  leakagePlan,
  uncoveredPlan,
} from "@/test-support/catalog-targets/fixtures";

import { PlanList } from "./PlanList";

const meta = {
  title: "Luigi/Catalog/PlanList",
  component: PlanList,
  args: {
    caption: "Plans of AI, ML and LLM systems",
    plans: [directInjectionPlan, leakagePlan, uncoveredPlan],
    emptyState: <EmptyState title="No plans match" description="Clear the search to see all." />,
  },
} satisfies Meta<typeof PlanList>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};
export const Empty: Story = { args: { plans: [] } };
