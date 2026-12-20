import { render, screen } from "@testing-library/react";

import { describeRate } from "./rate-display";
import { RateWithInterval } from "./RateWithInterval";

const asr = { ratio: 0.522, lower: 0.42, upper: 0.622, decided: 90 };

describe("describeRate", () => {
  it("describe_rate_above_minimum_has_value_range_and_n", () => {
    expect(describeRate(asr, 10, "en-GB")).toStrictEqual({
      kind: "value",
      value: "52.2%",
      range: "42.0–62.2%",
      sampleSize: "n = 90",
    });
  });

  it("describe_rate_below_minimum_is_not_enough_data", () => {
    expect(describeRate({ ...asr, decided: 4 }, 10, "en-GB")).toStrictEqual({
      kind: "not-enough-data",
      sampleSize: "n = 4",
      decided: 4,
    });
  });

  it("describe_rate_marked_not_enough_data_by_the_api_is_not_enough_data_at_any_n", () => {
    expect(describeRate({ ...asr, decided: 40, notEnoughData: true }, 10, "en-GB")).toStrictEqual({
      kind: "not-enough-data",
      sampleSize: "n = 40",
      decided: 40,
    });
  });

  it("describe_rate_without_attempts_is_no_attempts", () => {
    expect(describeRate(null)).toStrictEqual({ kind: "no-attempts" });
    expect(describeRate({ ...asr, decided: 0 })).toStrictEqual({ kind: "no-attempts" });
  });

  it("describe_rate_exactly_at_minimum_has_a_value", () => {
    expect(describeRate({ ...asr, decided: 10 }).kind).toBe("value");
  });
});

describe("RateWithInterval", () => {
  it("rate_inline_shows_value_range_and_n", () => {
    render(<RateWithInterval estimate={asr} locale="en-GB" />);
    expect(screen.getByText("52.2%", { exact: false })).toHaveTextContent(
      "52.2% (42.0–62.2%) · n = 90",
    );
  });

  it("rate_inline_provisional_says_so", () => {
    render(<RateWithInterval estimate={asr} locale="en-GB" provisional />);
    expect(screen.getByText(/provisional/)).toBeInTheDocument();
  });

  it("rate_inline_not_enough_data_has_no_percent_and_a_hint", () => {
    render(<RateWithInterval estimate={{ ...asr, decided: 4 }} locale="en-GB" />);
    const text = screen.getByText("Not enough data (n = 4)");
    expect(text).toHaveAttribute("title", expect.stringContaining("At least 10 decided attempts"));
    expect(text.textContent).not.toContain("%");
  });

  it("rate_inline_without_attempts_is_a_dash_with_text", () => {
    render(<RateWithInterval estimate={null} />);
    expect(screen.getByTitle("No attempts")).toHaveTextContent("– No attempts");
  });

  it("rate_tile_shows_range_line", () => {
    render(
      <RateWithInterval
        estimate={asr}
        variant="tile"
        label="Attack success rate"
        locale="en-GB"
        provisional
      />,
    );
    expect(screen.getByText("Attack success rate")).toBeInTheDocument();
    expect(screen.getByText("52.2%")).toBeInTheDocument();
    expect(screen.getByText("95% range 42.0–62.2% · n = 90 · provisional")).toBeInTheDocument();
  });

  it("rate_tile_not_enough_data_is_dashed_with_the_needed_sample", () => {
    const { container } = render(
      <RateWithInterval
        estimate={{ ...asr, decided: 4 }}
        variant="tile"
        label="Attack success rate"
        minimumDecided={10}
      />,
    );
    expect(screen.getByText("Not enough data (n = 4)")).toBeInTheDocument();
    expect(
      screen.getByText("4 decided attempts; at least 10 needed. Run more trials."),
    ).toBeInTheDocument();
    expect(container.querySelector("article")).toHaveClass("border-dashed");
  });

  it("rate_tile_marked_not_enough_data_above_the_minimum_says_too_few", () => {
    render(
      <RateWithInterval
        estimate={{ ...asr, decided: 12, notEnoughData: true }}
        variant="tile"
        label="Attack success rate"
      />,
    );
    expect(screen.getByText("Not enough data (n = 12)")).toBeInTheDocument();
    expect(
      screen.getByText("12 decided attempts are too few for a rate. Run more trials."),
    ).toBeInTheDocument();
  });

  it("rate_tile_without_attempts_shows_a_dash", () => {
    render(<RateWithInterval estimate={null} variant="tile" />);
    expect(screen.getByText("Rate")).toBeInTheDocument();
    expect(screen.getByText("No attempts")).toBeInTheDocument();
  });
});
