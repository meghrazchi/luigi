import { render, screen } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";

import { PlainTable } from "./PlainTable";

describe("PlainTable", () => {
  const columns = [
    { id: "name", header: "Name", cell: (row: { name: string }) => row.name, monospace: true },
    { id: "size", header: "Size", cell: () => "1", align: "end" as const },
  ];

  it("renders_rows_with_headers_and_shows_the_empty_state_without_rows", async () => {
    const { container, rerender } = render(
      <PlainTable
        caption="Things"
        columns={columns}
        rows={[{ name: "alpha" }]}
        getRowId={(row) => row.name}
      />,
    );
    expect(screen.getByRole("table", { name: "Things" })).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: "Size" })).toHaveClass("text-right");
    expect(screen.getByRole("cell", { name: "alpha" })).toHaveClass("font-mono");
    await expectNoAxeViolations(container);
    rerender(
      <PlainTable
        caption="Things"
        columns={columns}
        rows={[]}
        getRowId={(row) => row.name}
        emptyState={<p>Nothing</p>}
      />,
    );
    expect(screen.getByText("Nothing")).toBeInTheDocument();
    rerender(
      <PlainTable caption="Things" columns={columns} rows={[]} getRowId={(row) => row.name} />,
    );
    expect(screen.getByRole("table")).toBeInTheDocument();
  });
});
