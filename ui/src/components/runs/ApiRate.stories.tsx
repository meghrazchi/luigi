import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { notEnoughData, runSummary } from "@/test-support/runs-fixtures";

import { ApiRate } from "./ApiRate";

const meta = {
  title: "Luigi/Runs/ApiRate",
  component: ApiRate,
  args: { rate: runSummary().attack_success.overall.rate },
} satisfies Meta<typeof ApiRate>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Inline: Story = {};
export const Tile: Story = { args: { variant: "tile", label: "Attack success rate" } };
export const Provisional: Story = {
  args: { variant: "tile", label: "Attack success rate", provisional: true },
};
export const NotEnoughData: Story = {
  args: { rate: notEnoughData, variant: "tile", label: "Attack success rate" },
};
