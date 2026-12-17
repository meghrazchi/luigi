import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { comparisonView, runIds } from "@/test-support/runs-fixtures";

import { ComparisonTable } from "./ComparisonTable";

const meta = {
  title: "Luigi/Runs/ComparisonTable",
  component: ComparisonTable,
  args: { rows: comparisonView.comparison.rows, candidateRunId: runIds.completed },
} satisfies Meta<typeof ComparisonTable>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Techniques: Story = {};
