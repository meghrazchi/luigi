import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { plannedRun } from "@/test-support/runs-fixtures";

import { PlanSummaryCard } from "./PlanSummaryCard";

const meta = {
  title: "Luigi/Runs/PlanSummaryCard",
  component: PlanSummaryCard,
  args: { plan: plannedRun, onStart: () => undefined },
} satisfies Meta<typeof PlanSummaryCard>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Ready: Story = {};
export const Computing: Story = { args: { plan: undefined } };
export const Refused: Story = {
  args: {
    plan: undefined,
    notice: (
      <p className="text-body-md text-crimson-alert">
        The database is not ready. Run luigi doctor.
      </p>
    ),
    startDisabledReason: "Starts once the dry run is ready.",
  },
};
export const NoRunnerRole: Story = {
  args: { startDisabledReason: "You need the runner role to start runs." },
};
