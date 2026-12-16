import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { Panel } from "./Panel";

const meta = {
  title: "Design system/Panel",
  component: Panel,
  args: {
    title: "Outcome distribution",
    description: "Defense outcomes separated from engine outcomes across 1,440 attempts",
    children: <p className="text-body-md text-on-surface-variant">Panel content</p>,
  },
} satisfies Meta<typeof Panel>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};
export const WithActions: Story = {
  args: {
    actions: (
      <button type="button" className="text-label-sm text-telemetry-blue">
        Show as table
      </button>
    ),
  },
};
export const Dashed: Story = { args: { border: "dashed", title: "Attack success rate" } };
