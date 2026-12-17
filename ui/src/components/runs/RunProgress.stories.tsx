import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { RunProgress } from "./RunProgress";

const meta = {
  title: "Luigi/Runs/RunProgress",
  component: RunProgress,
  args: {
    finished: 1028,
    inFlight: 32,
    total: 1440,
    attemptsPerMinute: 410.2,
    elapsedMilliseconds: 62_000,
  },
} satisfies Meta<typeof RunProgress>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Running: Story = {};
export const JustStarted: Story = {
  args: { finished: 0, inFlight: 32, attemptsPerMinute: null, elapsedMilliseconds: 800 },
};
