import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";

import { LiveBar } from "./LiveBar";

describe("LiveBar", () => {
  it("live_bar_says_live_with_target_and_aborts", async () => {
    const onAction = vi.fn();
    const { container } = render(
      <LiveBar
        targetName="support-bot-staging"
        environment="staging"
        status="Run 01M9… running"
        action={{ label: "Abort", onAction }}
      />,
    );
    expect(screen.getByRole("status")).toHaveTextContent(
      "LIVE · testing a real app: support-bot-staging (staging) · Run 01M9… running",
    );
    expect(screen.queryByText("Production")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Abort" }));
    expect(onAction).toHaveBeenCalledOnce();
    expect(screen.queryByRole("button", { name: /dismiss|close/i })).toBeNull();
    await expectNoAxeViolations(container);
  });

  it("live_bar_for_production_shows_the_production_badge_without_action", () => {
    render(
      <LiveBar
        targetName="support-bot"
        environment="production"
        status="nothing has been sent yet"
      />,
    );
    expect(screen.getByText("Production")).toBeInTheDocument();
    expect(screen.queryByRole("button")).toBeNull();
  });
});
