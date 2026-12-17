import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { triageStates } from "../finding-model";
import { SeenAgainBadge, TriageChip } from "./TriageChip";

const meta = {
  title: "Luigi/Findings/TriageChip",
  component: TriageChip,
  args: { state: "open" },
} satisfies Meta<typeof TriageChip>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Open: Story = {};
export const AllStates: Story = {
  render: () => (
    <div className="flex flex-wrap gap-sm">
      {triageStates.map((state) => (
        <TriageChip key={state} state={state} />
      ))}
    </div>
  ),
};
export const SeenAgain: Story = {
  render: () => (
    <SeenAgainBadge
      detailed
      seenAgain={{
        marked: "fixed",
        since: "2026-12-14T08:00:00Z",
        latest_failure_at: "2026-12-15T10:00:53Z",
      }}
    />
  ),
};
