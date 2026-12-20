import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { RateWithInterval } from "./RateWithInterval";

// ASR of docs/design/luigi_run_summary, used as a fixture only (ADR-0063).
const meta = {
  title: "Luigi/RateWithInterval",
  component: RateWithInterval,
  args: {
    estimate: { ratio: 0.522, lower: 0.42, upper: 0.622, decided: 90 },
    label: "Attack success rate",
    locale: "en-GB",
  },
} satisfies Meta<typeof RateWithInterval>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Inline: Story = {};
export const InlineProvisional: Story = { args: { provisional: true } };
export const InlineNotEnoughData: Story = {
  args: { estimate: { ratio: 0.5, lower: 0.15, upper: 0.85, decided: 4 } },
};
export const InlineNoAttempts: Story = { args: { estimate: null } };
export const Tile: Story = { args: { variant: "tile" } };
export const TileNotEnoughData: Story = {
  args: { variant: "tile", estimate: { ratio: 0.5, lower: 0.15, upper: 0.85, decided: 4 } },
};
export const TileNoAttempts: Story = { args: { variant: "tile", estimate: null } };
