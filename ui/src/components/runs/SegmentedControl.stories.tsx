import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { SegmentedControl } from "./SegmentedControl";

const meta = {
  title: "Luigi/Runs/SegmentedControl",
  component: SegmentedControl,
  args: {
    label: "Mode",
    value: "sandbox",
    onValueChange: () => undefined,
    options: [
      { value: "sandbox", label: "Sandbox" },
      { value: "live", label: "Live" },
      { value: "both", label: "Both" },
    ],
  },
} satisfies Meta<typeof SegmentedControl>;

export default meta;
type Story = StoryObj<typeof meta>;

export const SandboxSelected: Story = {};
export const BothSelected: Story = { args: { value: "both" } };
