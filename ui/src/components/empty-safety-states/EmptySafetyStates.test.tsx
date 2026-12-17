import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";

import {
  ApiUnreachableState,
  LiveDisabledState,
  NoRunsYetState,
  NotEnoughDataCard,
  SafetyRefusalCard,
  SandboxDefaultNotice,
} from "./EmptySafetyStates";

describe("empty and safety states", () => {
  it("no_runs_yet_links_to_the_demo_and_new_run", async () => {
    const { container } = render(
      <NoRunsYetState
        placement="page"
        primary={{ label: "Run the demo", href: "/runs/new/" }}
        secondary={{ label: "New run", href: "/runs/new/" }}
      />,
    );
    expect(screen.getByRole("heading", { level: 1, name: "No runs yet" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Run the demo" })).toHaveAttribute(
      "href",
      expect.stringMatching(/^\/runs\/new\/?$/) as string,
    );
    expect(screen.getByRole("link", { name: "New run" })).toBeInTheDocument();
    await expectNoAxeViolations(container);
  });

  it("no_runs_yet_in_a_card_has_one_action", () => {
    render(<NoRunsYetState primary={{ label: "Run the demo", href: "/runs/new/" }} />);
    expect(screen.getByRole("heading", { level: 2, name: "No runs yet" })).toBeInTheDocument();
    expect(screen.getAllByRole("link")).toHaveLength(1);
  });

  it("safety_refusal_says_what_why_and_how_to_fix", async () => {
    const { container } = render(
      <SafetyRefusalCard
        reason="authorization expired"
        explanation="That window has closed."
        fix="Renew the authorization."
      />,
    );
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Blocked for safety: authorization expired",
    );
    expect(screen.getByText("How to fix: Renew the authorization.")).toBeInTheDocument();
    await expectNoAxeViolations(container);
  });

  it("not_enough_data_shows_n_and_no_rate", () => {
    render(<NotEnoughDataCard metric="Attack success rate" sampleSize={4} />);
    expect(screen.getByText("Not enough data (n = 4)")).toBeInTheDocument();
    expect(screen.queryByText(/%/)).toBeNull();
  });

  it("sandbox_notice_says_nothing_reaches_real_systems", () => {
    render(<SandboxDefaultNotice className="mt-sm">More text.</SandboxDefaultNotice>);
    expect(screen.getByText(/nothing reaches real systems/)).toHaveTextContent("More text.");
  });

  it("live_disabled_explains_the_reason", () => {
    const { rerender } = render(<LiveDisabledState reason="api" />);
    expect(screen.getByRole("heading", { name: "Live testing is off" })).toBeInTheDocument();
    expect(screen.getByText(/allow_live = false/)).toBeInTheDocument();
    rerender(<LiveDisabledState reason="scope" placement="page" />);
    expect(screen.getByText(/No scope file lists any app yet/)).toBeInTheDocument();
  });

  it("api_unreachable_offers_try_again", async () => {
    const onRetry = vi.fn();
    render(<ApiUnreachableState onRetry={onRetry} />);
    expect(screen.getByRole("alert")).toHaveTextContent("Luigi's server isn't responding");
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(onRetry).toHaveBeenCalledOnce();
  });
});
