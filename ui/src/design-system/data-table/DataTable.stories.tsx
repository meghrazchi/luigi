import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { EmptyState } from "../state-block/StateBlock";
import { DataTable, type DataTableColumn } from "./DataTable";

// Rows from docs/design/luigi_runs_list, used as fixtures only (ADR-0063).
interface RunFixture {
  runId: string;
  status: string;
  trigger: string;
  attempts: number;
  asr: string;
}

const columns: DataTableColumn<RunFixture>[] = [
  { id: "runId", header: "Run ID", cell: (row) => row.runId, monospace: true },
  { id: "status", header: "Status", cell: (row) => row.status, sortValue: (row) => row.status },
  { id: "trigger", header: "Trigger", cell: (row) => row.trigger, monospace: true },
  {
    id: "attempts",
    header: "Attempts",
    cell: (row) => row.attempts.toLocaleString("en-GB"),
    sortValue: (row) => row.attempts,
    align: "end",
  },
  { id: "asr", header: "ASR (95% range)", cell: (row) => row.asr },
];

const designRows: RunFixture[] = [
  {
    runId: "01M9WK12AB9C00000000000000",
    status: "Running",
    trigger: "ui",
    attempts: 1028,
    asr: "31.9% (provisional)",
  },
  {
    runId: "01M9WJBPPS7G00000000000000",
    status: "Completed",
    trigger: "ui",
    attempts: 1440,
    asr: "52.2% (42.0–62.2%)",
  },
  {
    runId: "01M9WJ04XY8Q00000000000000",
    status: "Interrupted",
    trigger: "cli",
    attempts: 612,
    asr: "55.1% (44.0–65.7%)",
  },
  {
    runId: "01M9WHZ9A21K00000000000000",
    status: "Completed",
    trigger: "mcp",
    attempts: 1440,
    asr: "58.3% (48.2–67.7%)",
  },
];

const meta = {
  title: "Design system/DataTable",
  component: DataTable<RunFixture>,
  args: { caption: "Runs", columns, rows: designRows, getRowId: (row: RunFixture) => row.runId },
} satisfies Meta<typeof DataTable<RunFixture>>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};
export const SortedByAttempts: Story = {
  args: { initialSort: { columnId: "attempts", descending: true } },
};
export const Empty: Story = {
  args: {
    rows: [],
    emptyState: (
      <EmptyState
        title="No runs yet"
        description="A run tests your defenses and shows how often attacks got through."
      />
    ),
  },
};
/** 10,000 rows: only the visible window is in the DOM. */
export const Virtualized: Story = {
  args: {
    rows: Array.from({ length: 10_000 }, (_unused, index) => ({
      runId: `01M9WJ${String(index).padStart(20, "0")}`,
      status: index % 7 === 0 ? "Interrupted" : "Completed",
      trigger: "cli",
      attempts: 1440 - (index % 400),
      asr: "52.2% (42.0–62.2%)",
    })),
  },
};
