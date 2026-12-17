import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { tradeOffPoints } from "@/test-support/statistics-fixtures";

import { TradeOffChart } from "./TradeOffChart";

const meta = {
  title: "Luigi/Statistics/TradeOffChart",
  component: TradeOffChart,
  args: { locale: "en-GB", points: tradeOffPoints },
} satisfies Meta<typeof TradeOffChart>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const NotEnoughData: Story = { args: { points: tradeOffPoints.slice(2) } };
