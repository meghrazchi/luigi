import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";

import { Glossary } from "./Glossary";
import { glossaryTerms } from "./glossary-terms";
import { InlineCode } from "./InlineCode";
import { StatisticalGuide } from "./StatisticalGuide";

describe("Glossary", () => {
  it("glossary_lists_every_term_with_an_anchor", async () => {
    const { container } = render(<Glossary />);
    expect(screen.getByText(`${glossaryTerms.length.toString()} terms`)).toBeInTheDocument();
    expect(container.querySelector("#term-attack-success-rate-asr")).toHaveTextContent(
      "Share of decided attack attempts that got past the defenses. Lower is better.",
    );
    await expectNoAxeViolations(container);
  });

  it("glossary_search_filters_by_term_and_meaning", async () => {
    render(<Glossary />);
    const search = screen.getByLabelText("Search the glossary");
    await userEvent.type(search, "wilson");
    const list = screen.getByRole("term", { name: "" }).closest("dl")!;
    expect(
      within(list)
        .getAllByRole("term")
        .map((term) => term.textContent),
    ).toContain("Wilson interval");
    expect(screen.getByText(/terms match “wilson”/)).toBeInTheDocument();
    await userEvent.clear(search);
    await userEvent.type(search, "zzzz");
    expect(screen.getByText(/No term matches/)).toBeInTheDocument();
  });

  it("glossary_accepts_its_own_terms", () => {
    render(<Glossary terms={[glossaryTerms[0]!]} />);
    expect(screen.getByText("1 terms")).toBeInTheDocument();
  });
});

describe("InlineCode", () => {
  it("inline_code_marks_backtick_parts_as_code", () => {
    const { container } = render(<InlineCode text="Outcome `ControlHeld` here" />);
    expect(container.querySelector("code")).toHaveTextContent("ControlHeld");
    expect(container).toHaveTextContent("Outcome ControlHeld here");
  });
});

describe("StatisticalGuide", () => {
  it("statistical_guide_says_which_direction_is_good", async () => {
    const { container } = render(<StatisticalGuide />);
    expect(screen.getAllByText("Lower is better")).toHaveLength(2);
    expect(
      screen.getByRole("heading", { level: 3, name: "95% range (Wilson interval)" }),
    ).toBeInTheDocument();
    await expectNoAxeViolations(container);
  });
});
