import { render, screen } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";

import { triageStateLabel, triageStates } from "../finding-model";
import { SeenAgainBadge, TriageChip } from "./TriageChip";

describe("TriageChip", () => {
  it.each(triageStates)("triage_chip_%s_shows_its_label_and_exact_name", async (state) => {
    const { container } = render(<TriageChip state={state} />);
    expect(screen.getByTitle(`Triage state ${state}`).textContent).toContain(
      triageStateLabel(state),
    );
    await expectNoAxeViolations(container);
  });
});

describe("SeenAgainBadge", () => {
  const seenAgain = {
    marked: "accepted-risk" as const,
    since: "2026-12-14T08:00:00Z",
    latest_failure_at: "2026-12-15T10:00:53Z",
  };

  it("seen_again_badge_short_shows_only_the_badge", () => {
    render(<SeenAgainBadge seenAgain={seenAgain} />);
    expect(screen.getByText("Seen again")).toBeVisible();
    expect(screen.queryByText(/Marked/)).toBeNull();
  });

  it("seen_again_badge_detailed_says_what_was_marked_and_when", async () => {
    const { container } = render(<SeenAgainBadge seenAgain={seenAgain} detailed />);
    expect(screen.getByText(/Marked accepted risk/)).toBeVisible();
    expect(screen.getByText(/got through again at/)).toBeVisible();
    await expectNoAxeViolations(container);
  });
});
