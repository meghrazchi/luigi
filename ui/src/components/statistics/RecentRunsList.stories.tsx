import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { completedRun, runningRun } from "@/test-support/statistics-fixtures";

import { RecentRunsList } from "./RecentRunsList";

const meta = {
  title: "Luigi/Statistics/RecentRunsList",
  component: RecentRunsList,
  args: { runs: [runningRun, completedRun], timeZone: "UTC", locale: "en-GB" },
} satisfies Meta<typeof RecentRunsList>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};
export const WithRate: Story = {
  args: {
    renderRate: () => <span className="text-label-sm">ASR 52.2% (42.0–62.2%) · n = 90</span>,
  },
};
