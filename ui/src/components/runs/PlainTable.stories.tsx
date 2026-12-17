import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { PlainTable } from "./PlainTable";

interface ExampleRow {
  name: string;
  count: string;
}

const rows: ExampleRow[] = [
  { name: "setup-code-extraction", count: "120" },
  { name: "inbox-message-send-email-canary", count: "120" },
];

function ExampleTable({ empty = false }: { empty?: boolean }) {
  return (
    <PlainTable<ExampleRow>
      caption="Scenarios"
      rows={empty ? [] : rows}
      getRowId={(row) => row.name}
      emptyState={<p>No scenarios</p>}
      columns={[
        { id: "name", header: "Scenario", monospace: true, cell: (row) => row.name },
        { id: "count", header: "Attempts", align: "end", cell: (row) => row.count },
      ]}
    />
  );
}

const meta = {
  title: "Luigi/Runs/PlainTable",
  component: ExampleTable,
} satisfies Meta<typeof ExampleTable>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Rows: Story = {};
export const Empty: Story = { args: { empty: true } };
