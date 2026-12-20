import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { ApiRate } from "./ApiRate";
import { runPage, runSummary } from "@/test-support/runs-fixtures";

import { RunsTable } from "./RunsTable";

const meta = {
  title: "Luigi/Runs/RunsTable",
  component: RunsTable,
  args: {
    runs: runPage.runs,
    rateCell: (run) => (
      <ApiRate
        rate={runSummary().attack_success.overall.rate}
        provisional={run.status === "running"}
      />
    ),
    emptyState: <p>No runs yet</p>,
  },
} satisfies Meta<typeof RunsTable>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Runs: Story = {};
export const Empty: Story = { args: { runs: [] } };
