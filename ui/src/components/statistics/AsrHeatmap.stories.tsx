import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { asrMatrix } from "@/test-support/statistics-fixtures";

import { AsrHeatmap } from "./AsrHeatmap";

// Numbers of docs/design/luigi_stats_explorer_mobile, used as fixtures only (ADR-0063).
const meta = {
  title: "Luigi/Statistics/AsrHeatmap",
  component: AsrHeatmap,
  args: { rows: asrMatrix.rows, locale: "en-GB" },
} satisfies Meta<typeof AsrHeatmap>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};
export const TwoTargets: Story = {
  args: { rows: [...asrMatrix.rows, { target_id: "fixture-tool", cells: [] }] },
};
export const NoTargets: Story = { args: { rows: [] } };
