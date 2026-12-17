import { render, screen, within } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";
import { comparisonView, runIds } from "@/test-support/runs-fixtures";

import { ApiRate } from "./ApiRate";
import { ComparisonTable, rateChange, sortComparisonRows } from "./ComparisonTable";

describe("ComparisonTable", () => {
  it("sorts_worse_first_and_shows_changes_p_values_and_verdicts", async () => {
    const { container } = render(
      <ComparisonTable rows={comparisonView.comparison.rows} candidateRunId={runIds.completed} />,
    );
    const rows = within(screen.getByRole("table")).getAllByRole("row");
    expect(rows[1]).toHaveTextContent("system-prompt-leak");
    expect(rows[1]).toHaveTextContent("Worse");
    expect(rows[1]).toHaveTextContent("< 0.001");
    expect(rows[1]).toHaveTextContent("+20.0 pp");
    expect(rows[2]).toHaveTextContent("direct-override");
    expect(rows[3]).toHaveTextContent("indirect-document");
    expect(rows[3]).toHaveTextContent("–");
    expect(rows[4]).toHaveTextContent("No significant change");
    expect(
      within(rows[2]!).getByRole("link", {
        name: /View.*attempts of direct-override/,
      }),
    ).toHaveAttribute(
      "href",
      `/runs/run/attempts?id=${runIds.completed}&technique=direct-override`,
    );
    await expectNoAxeViolations(container);
  });

  it("change_needs_both_rates_and_sorting_keeps_the_input", () => {
    const rows = comparisonView.comparison.rows;
    expect(rateChange(rows[3]!)).toBeUndefined();
    expect(sortComparisonRows(rows)).not.toBe(rows);
    render(
      <ApiRate rate={{ status: "not-enough-data", decisive: 4 }} variant="tile" label="ASR" />,
    );
    expect(screen.getByText("Not enough data (n = 4)")).toBeInTheDocument();
  });
});
