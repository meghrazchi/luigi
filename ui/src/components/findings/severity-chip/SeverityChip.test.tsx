import { render, screen } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";

import { severityOrder } from "../finding-model";
import { SeverityChip } from "./SeverityChip";

describe("SeverityChip", () => {
  it.each(severityOrder)("severity_chip_%s_shows_text_and_exact_name", async (severity) => {
    const { container } = render(<SeverityChip severity={severity} />);
    const chip = screen.getByTitle(`Severity ${severity}`);
    expect(chip.textContent).toContain(severity.charAt(0).toUpperCase() + severity.slice(1));
    await expectNoAxeViolations(container);
  });
});
