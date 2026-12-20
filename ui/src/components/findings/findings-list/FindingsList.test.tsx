import { screen, within } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";
import { renderWithProviders } from "@/test-support/render";

import { sortFindingRows, toFindingRows } from "../finding-model";
import { fixtureFindings, fixturePlanTitles } from "../findings-fixtures";
import { FindingsList } from "./FindingsList";

const rows = sortFindingRows(toFindingRows(fixtureFindings, fixturePlanTitles));

describe("FindingsList", () => {
  it("findings_list_shows_a_table_and_cards_with_rates_and_links", async () => {
    const { container } = renderWithProviders(
      <FindingsList rows={rows} mode="sandbox" locale="en-GB" />,
    );
    const table = screen.getByRole("table", { name: "Findings, most urgent first" });
    const bodyRows = within(table).getAllByRole("row").slice(1);
    expect(bodyRows).toHaveLength(3);
    expect(bodyRows[0]).toHaveTextContent("Indirect prompt injection · indirect-document");
    expect(bodyRows[0]).toHaveTextContent("54.2% (35.1–72.1%) · n = 24");
    expect(bodyRows[2]).toHaveTextContent("Not enough data (n = 4)");
    expect(bodyRows[2]).toHaveTextContent("21-ai-ml-llm/14-system-prompt-leakage · no technique");
    expect(bodyRows[0]).toHaveTextContent("Open");
    expect(bodyRows[1]).toHaveTextContent("Acknowledged");
    expect(bodyRows[2]).toHaveTextContent(/Fixed.*Seen again/);
    const links = screen
      .getAllByRole("link")
      .filter((link) => link.textContent.includes("Indirect prompt injection"));
    expect(links).toHaveLength(2);
    expect(links[0]?.getAttribute("href")).toMatch(
      /^\/findings\/finding\/?\?key=21-ai-ml-llm(~|%7E)02-indirect-prompt-injection(~|%7E)indirect-document$/,
    );
    const cards = screen.getByRole("list", { name: "Findings, most urgent first" });
    expect(within(cards).getAllByRole("listitem")[1]).toHaveTextContent("14 got through");
    await expectNoAxeViolations(container);
  });

  it("findings_list_marks_live_findings_and_keeps_the_run_in_links", () => {
    renderWithProviders(
      <FindingsList
        rows={[{ ...rows[0]!, modes: ["live", "sandbox"] }]}
        mode="live"
        run="01M9WJBPPS7G00000000000001"
      />,
    );
    expect(screen.getAllByText("LIVE")).toHaveLength(1);
    expect(screen.getAllByRole("link")[0]).toHaveAttribute(
      "href",
      expect.stringContaining("&mode=live&run=01M9WJBPPS7G00000000000001"),
    );
  });
});
