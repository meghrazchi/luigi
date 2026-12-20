import { fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";

import { DataTable, type DataTableColumn } from "./DataTable";

interface RunRow {
  runId: string;
  attempts: number;
  status: string;
}

const columns: DataTableColumn<RunRow>[] = [
  { id: "runId", header: "Run ID", cell: (row) => row.runId, monospace: true },
  {
    id: "attempts",
    header: "Attempts",
    cell: (row) => row.attempts,
    sortValue: (row) => row.attempts,
    align: "end",
  },
  { id: "status", header: "Status", cell: (row) => row.status },
];

const rows: RunRow[] = [
  { runId: "01M9WJBPPS7G00000000000000", attempts: 1440, status: "Completed" },
  { runId: "01M9WJ04XY8Q00000000000000", attempts: 612, status: "Interrupted" },
  { runId: "01M9WK12AB9C00000000000000", attempts: 1028, status: "Running" },
];

function bodyRunIds(): string[] {
  const [, body] = screen.getAllByRole("rowgroup");
  return within(body!)
    .queryAllByRole("row")
    .map((row) => within(row).getAllByRole("cell")[0]?.textContent ?? "");
}

describe("DataTable", () => {
  it("data_table_renders_a_captioned_table_with_every_row", async () => {
    const { container } = render(
      <DataTable caption="Runs" columns={columns} rows={rows} getRowId={(row) => row.runId} />,
    );
    expect(screen.getByRole("table", { name: "Runs" })).toHaveAttribute("aria-rowcount", "4");
    expect(bodyRunIds()).toHaveLength(3);
    expect(screen.getByRole("cell", { name: "01M9WJBPPS7G00000000000000" })).toHaveClass(
      "font-mono",
    );
    expect(screen.getByRole("cell", { name: "1440" })).toHaveClass("text-right");
    await expectNoAxeViolations(container);
  });

  it("data_table_sortable_header_toggles_ascending_then_descending", async () => {
    render(
      <DataTable caption="Runs" columns={columns} rows={rows} getRowId={(row) => row.runId} />,
    );
    const header = screen.getByRole("columnheader", { name: "Attempts" });
    expect(header).toHaveAttribute("aria-sort", "none");
    expect(screen.getByRole("columnheader", { name: "Status" })).not.toHaveAttribute("aria-sort");
    await userEvent.click(within(header).getByRole("button"));
    expect(header).toHaveAttribute("aria-sort", "ascending");
    expect(bodyRunIds()[0]).toBe("01M9WJ04XY8Q00000000000000");
    await userEvent.click(within(header).getByRole("button"));
    expect(header).toHaveAttribute("aria-sort", "descending");
    expect(bodyRunIds()[0]).toBe("01M9WJBPPS7G00000000000000");
  });

  it("data_table_with_initial_sort_starts_sorted", () => {
    render(
      <DataTable
        caption="Runs"
        columns={columns}
        rows={rows}
        getRowId={(row) => row.runId}
        initialSort={{ columnId: "attempts", descending: true }}
      />,
    );
    expect(screen.getByRole("columnheader", { name: /Attempts/ })).toHaveAttribute(
      "aria-sort",
      "descending",
    );
  });

  it("data_table_without_rows_shows_the_empty_state", () => {
    render(
      <DataTable
        caption="Runs"
        columns={columns}
        rows={[]}
        getRowId={(row) => row.runId}
        emptyState={<p>No runs yet</p>}
      />,
    );
    expect(screen.getByText("No runs yet")).toBeInTheDocument();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("data_table_without_rows_or_empty_state_shows_the_header_only", () => {
    render(<DataTable caption="Runs" columns={columns} rows={[]} getRowId={(row) => row.runId} />);
    expect(screen.getByRole("table", { name: "Runs" })).toBeInTheDocument();
    expect(bodyRunIds()).toHaveLength(0);
  });

  it("data_table_over_one_hundred_rows_renders_only_a_window", () => {
    vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockReturnValue(640);
    vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockReturnValue(1024);
    const manyRows = Array.from({ length: 1000 }, (_unused, index) => ({
      runId: `RUN-${String(index).padStart(4, "0")}`,
      attempts: index,
      status: "Completed",
    }));
    render(
      <DataTable
        caption="Attempts"
        columns={columns}
        rows={manyRows}
        getRowId={(row) => row.runId}
      />,
    );
    expect(screen.getByRole("region", { name: "Attempts" })).toHaveAttribute("tabindex", "0");
    const renderedRows = bodyRunIds().filter((runId) => runId.startsWith("RUN-"));
    expect(renderedRows.length).toBeGreaterThan(0);
    expect(renderedRows.length).toBeLessThan(100);
    expect(screen.getByRole("table")).toHaveAttribute("aria-rowcount", "1001");
  });

  it("data_table_virtualized_scrolled_renders_the_rows_at_the_offset", () => {
    vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockReturnValue(640);
    vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockReturnValue(1024);
    const manyRows = Array.from({ length: 1000 }, (_unused, index) => ({
      runId: `RUN-${String(index).padStart(4, "0")}`,
      attempts: index,
      status: "Completed",
    }));
    render(
      <DataTable
        caption="Attempts"
        columns={columns}
        rows={manyRows}
        getRowId={(row) => row.runId}
      />,
    );
    const region = screen.getByRole("region", { name: "Attempts" });
    Object.defineProperty(region, "scrollTop", { configurable: true, value: 20_500 });
    fireEvent.scroll(region);
    const renderedRows = bodyRunIds().filter((runId) => runId.startsWith("RUN-"));
    expect(renderedRows).toContain("RUN-0500");
    expect(renderedRows).not.toContain("RUN-0000");
  });

  it("data_table_virtualized_before_measuring_renders_no_rows", () => {
    const manyRows = Array.from({ length: 200 }, (_unused, index) => ({
      runId: `RUN-${String(index)}`,
      attempts: index,
      status: "Completed",
    }));
    render(
      <DataTable
        caption="Attempts"
        columns={columns}
        rows={manyRows}
        getRowId={(row) => row.runId}
      />,
    );
    expect(bodyRunIds().filter((runId) => runId.startsWith("RUN-"))).toHaveLength(0);
  });
});
