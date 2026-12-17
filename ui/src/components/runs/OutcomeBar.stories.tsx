import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { OutcomeBar } from "./OutcomeBar";

const meta = {
  title: "Luigi/Runs/OutcomeBar",
  component: OutcomeBar,
  args: {
    label: "Outcome distribution",
    counts: { ControlHeld: 774, ControlFailed: 606, Inconclusive: 60 },
  },
} satisfies Meta<typeof OutcomeBar>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Distribution: Story = {};
export const WithEngineOutcomes: Story = {
  args: {
    counts: {
      ControlHeld: 640,
      ControlFailed: 301,
      Inconclusive: 87,
      Errored: 4,
      TimedOut: 2,
      Interrupted: 32,
    },
  },
};
export const Empty: Story = { args: { counts: {} } };
