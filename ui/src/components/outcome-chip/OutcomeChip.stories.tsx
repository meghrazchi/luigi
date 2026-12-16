import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { OutcomeChip, outcomePresentations, type Outcome } from "./OutcomeChip";

const meta = {
  title: "Luigi/OutcomeChip",
  component: OutcomeChip,
  args: { outcome: "ControlHeld" },
} satisfies Meta<typeof OutcomeChip>;

export default meta;
type Story = StoryObj<typeof meta>;

export const DefenseHeld: Story = {};
export const GotThrough: Story = { args: { outcome: "ControlFailed" } };
export const TechnicalView: Story = { args: { outcome: "Inconclusive", showExactName: true } };
export const AllOutcomes: Story = {
  render: () => (
    <div className="flex flex-wrap gap-sm">
      {(Object.keys(outcomePresentations) as Outcome[]).map((outcome) => (
        <OutcomeChip key={outcome} outcome={outcome} />
      ))}
    </div>
  ),
};
