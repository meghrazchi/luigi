import { render, screen } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";

import { SeverityChip, severityRank } from "./SeverityChip";

describe("SeverityChip", () => {
  it.each([
    ["critical", "Critical", 4],
    ["high", "High", 3],
    ["medium", "Medium", 2],
    ["low", "Low", 1],
  ] as const)("severity_%s_shows_its_word_and_rank", async (severity, label, rank) => {
    const { container } = render(<SeverityChip severity={severity} />);
    expect(screen.getByText(label)).toHaveAttribute("title", `Severity: ${label}`);
    expect(severityRank(severity)).toBe(rank);
    await expectNoAxeViolations(container);
  });
});
