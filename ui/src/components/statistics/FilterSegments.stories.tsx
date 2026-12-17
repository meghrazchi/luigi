import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { fn } from "storybook/test";

import { FilterSegments } from "./FilterSegments";

const meta = {
  title: "Luigi/Statistics/FilterSegments",
  component: FilterSegments,
  args: {
    label: "Mode",
    segments: [
      { value: "sandbox", label: "Sandbox" },
      { value: "live", label: "Live" },
      { value: "both", label: "Both (labeled)" },
    ],
    value: "sandbox",
    onValueChange: fn(),
  },
} satisfies Meta<typeof FilterSegments>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};
export const SecondChosen: Story = { args: { value: "live" } };
