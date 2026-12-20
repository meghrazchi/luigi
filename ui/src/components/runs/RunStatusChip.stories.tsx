import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { ModeBadge, RunStatusChip } from "./RunStatusChip";

const meta = {
  title: "Luigi/Runs/RunStatusChip",
  component: RunStatusChip,
  args: { status: "running" },
} satisfies Meta<typeof RunStatusChip>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Running: Story = {};
export const Completed: Story = { args: { status: "completed" } };
export const Aborted: Story = { args: { status: "aborted" } };
export const Interrupted: Story = { args: { status: "interrupted" } };
export const Modes: Story = {
  render: () => (
    <div className="flex gap-sm">
      <ModeBadge mode="sandbox" />
      <ModeBadge mode="live" />
    </div>
  ),
};
