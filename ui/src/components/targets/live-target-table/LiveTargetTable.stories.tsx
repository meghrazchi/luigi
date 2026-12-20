import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { EmptyState } from "@/design-system/state-block/StateBlock";
import { productionTarget, stagingTarget } from "@/test-support/catalog-targets/fixtures";

import { LiveTargetTable } from "./LiveTargetTable";

const meta = {
  title: "Luigi/Targets/LiveTargetTable",
  component: LiveTargetTable,
  args: {
    targets: [stagingTarget, productionTarget],
    emptyState: <EmptyState title="No apps yet" description="Add your staging app first." />,
  },
} satisfies Meta<typeof LiveTargetTable>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};
export const Empty: Story = { args: { targets: [] } };
