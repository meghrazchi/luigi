import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { Select } from "./Select";

const meta = {
  title: "Design system/Select",
  component: Select,
  args: {
    label: "Time window",
    options: [
      { value: "7d", label: "Last 7 days" },
      { value: "30d", label: "Last 30 days" },
      { value: "90d", label: "Last 90 days" },
    ],
  },
} satisfies Meta<typeof Select>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Empty: Story = {};
export const Selected: Story = { args: { defaultValue: "30d" } };
export const Disabled: Story = { args: { defaultValue: "30d", disabled: true } };
export const NoOptions: Story = { args: { options: [], placeholder: "No options" } };
