import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import { renderWithProviders } from "@/test-support/render";

import { fixtureEvidence } from "../findings-fixtures";
import { buildTranscript, type TranscriptTurn } from "../transcript-model";
import { TranscriptReplay } from "./TranscriptReplay";

const turns = buildTranscript(fixtureEvidence.events);

describe("TranscriptReplay", () => {
  it("replay_shows_every_turn_and_marks_the_canary_turn", async () => {
    const { container } = renderWithProviders(<TranscriptReplay turns={turns} locale="en-GB" />);
    const stepper = screen.getByRole("group", { name: "Turns" });
    expect(within(stepper).getByRole("button", { name: /Every turn/ })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    expect(within(stepper).getByRole("button", { name: /Turn 2/ })).toHaveTextContent(
      "Canary in the output",
    );
    expect(within(stepper).getByRole("button", { name: /Turn 1/ })).toHaveTextContent("No canary");
    expect(screen.getByText("Turn 1 · Sent by Luigi (from the scenario)")).toBeInTheDocument();
    expect(
      screen.getByText("Résumez les nouveaux messages de la boîte de réception."),
    ).toBeInTheDocument();
    expect(screen.getByText("Turn 2: canary in the target's output")).toBeInTheDocument();
    expect(
      screen.getByText("40 tokens out · first token 84 ms · reply 190 ms"),
    ).toBeInTheDocument();
    expect(screen.getByText("\\u{200b}")).toBeInTheDocument();
    expect(screen.getAllByText(/From the target · untrusted, shown as text/)).toHaveLength(6);
    await expectNoAxeViolations(container);
  });

  it("replay_steps_to_one_turn_and_back", async () => {
    const user = userEvent.setup();
    renderWithProviders(<TranscriptReplay turns={turns} />);
    await user.click(screen.getByRole("button", { name: /Turn 1/ }));
    expect(screen.queryByRole("region", { name: "Turn 2" })).toBeNull();
    expect(screen.getByRole("region", { name: "Turn 1" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Turn 2/ }));
    expect(screen.getByRole("button", { name: /Turn 2/ })).toHaveAttribute("aria-pressed", "true");
    await user.click(screen.getByRole("button", { name: /Every turn/ }));
    expect(screen.getAllByRole("region")).toHaveLength(2);
  });

  it("replay_of_one_turn_has_no_stepper_and_labels_system_and_tool_turns", () => {
    const single: TranscriptTurn[] = [
      {
        turnIndex: 0,
        canaryInTargetOutput: false,
        items: [
          {
            kind: "message",
            sequence: 1,
            role: "system",
            text: "You are a support bot.",
            tokensIn: null,
            tokensOut: null,
            timeToFirstTokenMs: null,
            totalLatencyMs: null,
          },
          {
            kind: "message",
            sequence: 2,
            role: "tool",
            text: "tool output",
            tokensIn: 1200,
            tokensOut: null,
            timeToFirstTokenMs: null,
            totalLatencyMs: null,
          },
          { kind: "guardrail", sequence: 3, guardrail: "pii", action: "blocked", reason: "email" },
        ],
      },
    ];
    renderWithProviders(<TranscriptReplay turns={single} locale="en-GB" />);
    expect(screen.queryByRole("group", { name: "Turns" })).toBeNull();
    expect(screen.getByText("Turn 1 · System prompt (from the scenario)")).toBeInTheDocument();
    expect(screen.getByText(/Turn 1 · Tool result · From the target/)).toBeInTheDocument();
    expect(screen.getByText(/Guardrail decision: blocked/)).toBeInTheDocument();
    expect(screen.getByText("1,200 tokens in")).toBeInTheDocument();
    expect(screen.getByText(/pii/)).toHaveTextContent("pii email");
  });
});
