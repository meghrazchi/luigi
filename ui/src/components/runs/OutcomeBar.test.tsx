import { render, screen } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";

import { OutcomeBar } from "./OutcomeBar";

describe("OutcomeBar", () => {
  it("lists_each_outcome_with_its_count_and_says_when_there_is_none", async () => {
    const { container, rerender } = render(
      <OutcomeBar
        label="Outcomes so far"
        counts={{ ControlHeld: 640, ControlFailed: 301, Skipped: 0 }}
      />,
    );
    const legend = screen.getByRole("list", { name: "Outcomes so far" });
    expect(legend).toHaveTextContent("Defense held 640");
    expect(legend).toHaveTextContent("Got through 301");
    expect(legend).not.toHaveTextContent("Skipped");
    await expectNoAxeViolations(container);
    rerender(<OutcomeBar label="Outcomes so far" counts={{}} />);
    expect(screen.getByText("No finished attempts yet.")).toBeInTheDocument();
  });
});
