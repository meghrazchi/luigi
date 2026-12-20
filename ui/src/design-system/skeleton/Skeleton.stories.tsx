import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { Skeleton } from "./Skeleton";

const meta = {
  title: "Design system/Skeleton",
  component: Skeleton,
  args: { label: "Loading the chart", className: "h-24 w-96", delayMs: 0 },
} satisfies Meta<typeof Skeleton>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Visible: Story = {};
/** The first 300 ms: nothing visible, only the screen reader text. */
export const BeforeDelay: Story = { args: { delayMs: 60_000 } };
