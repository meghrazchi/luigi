import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { Tabs } from "./Tabs";

const meta = {
  title: "Design system/Tabs",
  component: Tabs,
  args: {
    label: "Run sections",
    items: [
      { value: "summary", label: "Summary", content: <p className="text-on-surface">Summary</p> },
      {
        value: "attempts",
        label: "Attempts (1,440)",
        content: <p className="text-on-surface">Attempts</p>,
      },
      {
        value: "plan",
        label: "Plan and settings",
        content: <p className="text-on-surface">Plan</p>,
      },
    ],
  },
} satisfies Meta<typeof Tabs>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};
export const SecondSelected: Story = { args: { defaultValue: "attempts" } };
