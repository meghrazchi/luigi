import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { estimatedRate, outcomeRate, thinRate } from "@/test-support/statistics-fixtures";

import { OutcomeSplitBar } from "./OutcomeSplitBar";

// "Agent determinations" of docs/design/luigi_overview_mobile, used as fixtures only (ADR-0063).
const meta = {
  title: "Luigi/Statistics/OutcomeSplitBar",
  component: OutcomeSplitBar,
  args: { outcome: outcomeRate(estimatedRate(47, 90, 0.42, 0.622), 6), locale: "en-GB" },
} satisfies Meta<typeof OutcomeSplitBar>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};
export const NotEnoughData: Story = {
  args: { outcome: { rate: thinRate(7), counts: { failed: 3, held: 4, inconclusive: 1 } } },
};
export const NothingDecided: Story = {
  args: { outcome: { rate: thinRate(0), counts: { failed: 0, held: 0, inconclusive: 2 } } },
};
