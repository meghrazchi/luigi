import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { SeverityChip } from "./SeverityChip";

const meta = {
  title: "Luigi/Catalog/SeverityChip",
  component: SeverityChip,
  args: { severity: "critical" },
} satisfies Meta<typeof SeverityChip>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Critical: Story = {};
export const High: Story = { args: { severity: "high" } };
export const Medium: Story = { args: { severity: "medium" } };
export const Low: Story = { args: { severity: "low" } };
