import { render, screen, within } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";
import { runIds, runPage } from "@/test-support/runs-fixtures";

import { runHref, RunsTable } from "./RunsTable";

describe("RunsTable", () => {
  it("shows_each_run_with_its_actions_as_a_table_and_as_cards", async () => {
    const { container } = render(
      <RunsTable
        runs={runPage.runs}
        rateCell={(run) => `rate of ${run.run_id}`}
        emptyState={<p>None</p>}
      />,
    );
    const table = screen.getByRole("table", { name: "Runs, newest first" });
    const rows = within(table).getAllByRole("row");
    expect(rows).toHaveLength(5);
    expect(rows[1]).toHaveTextContent("Running");
    expect(rows[1]).toHaveTextContent("1,028 of 1,440");
    expect(rows[1]).toHaveTextContent("Still running");
    expect(within(rows[1]!).getByRole("link", { name: "Watch · Abort" })).toBeInTheDocument();
    expect(rows[2]).toHaveTextContent("2 m 13 s");
    expect(within(rows[2]!).getByRole("link", { name: "Compare" })).toHaveAttribute(
      "href",
      `/runs/compare?head=${runIds.completed}`,
    );
    expect(within(rows[3]!).getByRole("link", { name: "Resume →" })).toBeInTheDocument();
    expect(rows[2]).toHaveTextContent("Loopback — no VM isolation");
    expect(rows[4]).toHaveTextContent("LIVE");
    expect(rows[4]).toHaveTextContent("None (live)");
    const cards = screen.getByRole("list", { name: "Runs, newest first" });
    expect(within(cards).getAllByRole("listitem")).toHaveLength(4);
    expect(within(cards).getAllByText("Backend: Loopback — no VM isolation")).toHaveLength(3);
    expect(within(cards).getByRole("link", { name: /01M9WK12…/ })).toBeInTheDocument();
    expect(runHref("X")).toBe("/runs/run/?id=X");
    await expectNoAxeViolations(container);
  });

  it("shows_the_empty_state_without_runs", () => {
    render(<RunsTable runs={[]} rateCell={() => ""} emptyState={<p>No runs yet</p>} />);
    expect(screen.getByText("No runs yet")).toBeInTheDocument();
  });
});
