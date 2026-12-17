import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { directOverride, memoryWrite, unboundedUse } from "@/test-support/statistics-fixtures";

import { RateBarsChart } from "./RateBarsChart";

const bars = [directOverride, memoryWrite, unboundedUse].map((group) => ({
  id: group.key.value,
  label: group.key.value,
  rate: group.split.overall,
}));

const meta = {
  title: "Luigi/Statistics/RateBarsChart",
  component: RateBarsChart,
  args: {
    title: "Which techniques got through most often?",
    groupName: "Technique",
    bars,
    locale: "en-GB",
  },
} satisfies Meta<typeof RateBarsChart>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};
export const NotEnoughData: Story = { args: { bars: bars.slice(2) } };
