import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { OutcomeSplitBar } from "./OutcomeSplitBar";

// "Agent determinations" of docs/design/luigi_overview_mobile, used as fixtures only (ADR-0063).
const meta = {
  title: "Luigi/Statistics/OutcomeSplitBar",
  component: OutcomeSplitBar,
  args: { counts: { failed: 47, held: 43, inconclusive: 6 }, locale: "en-GB" },
} satisfies Meta<typeof OutcomeSplitBar>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};
export const NothingDecided: Story = { args: { counts: { failed: 0, held: 0, inconclusive: 2 } } };
