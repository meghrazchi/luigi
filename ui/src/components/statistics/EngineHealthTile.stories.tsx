import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { healthyEngine } from "@/test-support/statistics-fixtures";

import { EngineHealthTile } from "./EngineHealthTile";

const meta = {
  title: "Luigi/Statistics/EngineHealthTile",
  component: EngineHealthTile,
  args: { health: healthyEngine, locale: "en-GB" },
} satisfies Meta<typeof EngineHealthTile>;

export default meta;
type Story = StoryObj<typeof meta>;

export const AllClean: Story = {};
export const WithProblems: Story = {
  args: { health: { ...healthyEngine, errored: 3, timed_out: 1 } },
};
