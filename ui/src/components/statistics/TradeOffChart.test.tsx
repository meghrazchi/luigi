import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import {
  estimatedRate,
  outcomeRate,
  thinRate,
  tradeOffPoints,
} from "@/test-support/statistics-api";

import { TradeOffChart, postureNames, type TradeOffPoint } from "./TradeOffChart";

const locale = "en-GB";

describe("trade-off chart", () => {
  it("trade_off_with_estimated_points_draws_them_and_lists_thin_ones", async () => {
    const { container } = render(<TradeOffChart points={tradeOffPoints} locale={locale} />);
    expect(
      screen.getByRole("figure", {
        name: "Does a defense that stops attacks also refuse harmless requests?",
      }),
    ).toBeInTheDocument();
    expect(screen.getByText(/2 of 3 settings have both rates\./)).toBeInTheDocument();
    expect(
      screen.getByText(/Sandbox · fixture-chatbot · defenses on: attack success 20\.0%/),
    ).toBeInTheDocument();
    const thin = screen.getByRole("heading", { name: /Not enough data/ }).parentElement;
    expect(thin).toHaveTextContent(
      "Live · support-bot · as deployed · attacks n = 4 · harmless requests n = 12",
    );
    await expectNoAxeViolations(container);
  });

  it("trade_off_table_shows_both_rates_with_ranges_and_n", async () => {
    render(<TradeOffChart points={tradeOffPoints} locale={locale} />);
    await userEvent.setup().click(screen.getByRole("button", { name: "Show as table" }));
    const table = screen.getByRole("table");
    const rows = within(table).getAllByRole("row");
    expect(rows).toHaveLength(4);
    expect(rows[1]).toHaveTextContent("Sandboxfixture-chatbotdefenses on20.0%");
    expect(rows[1]).toHaveTextContent("n = 10");
    expect(rows[1]).toHaveTextContent("n = 24");
    expect(rows[3]).toHaveTextContent("Not enough data (n = 4)–n = 4");
  });

  it("trade_off_without_points_with_both_rates_draws_no_chart", () => {
    const thinOnly: TradeOffPoint = {
      execution_mode: "sandbox",
      target_id: "fixture-chatbot",
      posture: "mixed",
      attack_success: outcomeRate(estimatedRate(5, 10, 0.237, 0.763)),
      false_refusal: outcomeRate(thinRate(2)),
    };
    render(<TradeOffChart points={[thinOnly]} locale={locale} />);
    expect(screen.queryByRole("figure")).toBeNull();
    expect(screen.getByText(/No defense setting has at least 10/)).toBeInTheDocument();
    expect(screen.getByText(/Sandbox · fixture-chatbot · mixed defenses/)).toBeInTheDocument();
  });

  it("trade_off_with_no_points_says_so_and_lists_nothing", () => {
    render(<TradeOffChart points={[]} />);
    expect(screen.getByText(/No defense setting has at least 10/)).toBeInTheDocument();
    expect(screen.queryByRole("list")).toBeNull();
    expect(postureNames["as-deployed"]).toBe("as deployed");
  });
});
