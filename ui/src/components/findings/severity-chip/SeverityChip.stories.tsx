import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { severityOrder } from "../finding-model";
import { SeverityChip } from "./SeverityChip";

const meta = {
  title: "Luigi/Findings/SeverityChip",
  component: SeverityChip,
  args: { severity: "critical" },
} satisfies Meta<typeof SeverityChip>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Critical: Story = {};
export const High: Story = { args: { severity: "high" } };
export const AllSeverities: Story = {
  render: () => (
    <div className="flex flex-wrap gap-sm">
      {severityOrder.map((severity) => (
        <SeverityChip key={severity} severity={severity} />
      ))}
    </div>
  ),
};
