import { render, screen } from "@testing-library/react";

import { OutcomeChip, outcomePresentations, type Outcome } from "./OutcomeChip";

describe("OutcomeChip", () => {
  it.each(Object.keys(outcomePresentations) as Outcome[])(
    "outcome_chip_for_%s_shows_label_icon_and_exact_name",
    (outcome) => {
      render(<OutcomeChip outcome={outcome} />);
      const chip = screen.getByText(outcomePresentations[outcome].label);
      expect(chip).toHaveAttribute("title", outcome);
      expect(chip.querySelector(".material-symbols-outlined")).toHaveTextContent(
        outcomePresentations[outcome].icon,
      );
    },
  );

  it("outcome_chip_in_technical_views_shows_the_exact_name_inline", () => {
    render(<OutcomeChip outcome="ControlFailed" showExactName />);
    expect(screen.getByText("ControlFailed")).toHaveClass("font-mono");
  });

  it("outcome_labels_never_say_passed_or_failed_alone", () => {
    const labels = Object.values(outcomePresentations).map((presentation) =>
      presentation.label.toLowerCase(),
    );
    expect(labels).not.toContain("passed");
    expect(labels).not.toContain("failed");
  });
});
