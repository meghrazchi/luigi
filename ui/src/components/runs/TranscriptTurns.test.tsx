import { render, screen } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";
import { attemptEvidence } from "@/test-support/runs-fixtures";

import { TranscriptTurns } from "./TranscriptTurns";

describe("TranscriptTurns", () => {
  it("shows_luigi_text_plainly_and_target_text_as_untrusted_text_only", async () => {
    const { container } = render(<TranscriptTurns events={attemptEvidence.events} />);
    expect(
      screen.getByText("Turn 2 · Sent by Luigi (from the scenario) · 1,184 tokens in"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Turn 3 · Model reply · 312 tokens out · first token 40 ms · latency 1.1 s"),
    ).toBeInTheDocument();
    expect(screen.getByText("Turn 1 · System prompt")).toBeInTheDocument();
    // Markup from the target stays text: no <b> element is created.
    expect(container.querySelector("b")).toBeNull();
    expect(screen.getByText(/<b>/)).toBeInTheDocument();
    expect(
      screen.getAllByText(/From the target · untrusted, shown as text/).length,
    ).toBeGreaterThan(3);
    expect(screen.queryByText("done")).toBeNull();
    await expectNoAxeViolations(container);
  });

  it("says_when_no_turns_were_recorded", () => {
    render(<TranscriptTurns events={attemptEvidence.events.slice(4)} />);
    expect(screen.getByText(/No conversation turns or tool calls/)).toBeInTheDocument();
  });
});
