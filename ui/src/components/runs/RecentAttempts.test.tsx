import { fireEvent, render, screen } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";
import { attemptIds } from "@/test-support/runs-fixtures";

import { RecentAttempts, type FinishedAttempt } from "./RecentAttempts";

const first: FinishedAttempt = {
  attempt_id: attemptIds.first,
  outcome: "ControlFailed",
  duration_milliseconds: 84,
};
const second: FinishedAttempt = {
  attempt_id: attemptIds.second,
  outcome: "ControlHeld",
  duration_milliseconds: 1400,
};

describe("RecentAttempts", () => {
  it("holds_still_on_hover_and_focus_and_catches_up_after", async () => {
    const { container, rerender } = render(<RecentAttempts attempts={[first]} />);
    // Next.js adds the trailing slash only in the build (trailingSlash: true).
    expect(screen.getByRole("link", { name: attemptIds.first })).toHaveAttribute(
      "href",
      `/runs/attempt?id=${attemptIds.first}`,
    );
    await expectNoAxeViolations(container);
    const section = screen.getByRole("region", { name: "Recent attempts" });
    fireEvent.pointerEnter(section);
    expect(screen.getByText("Paused")).toBeInTheDocument();
    rerender(<RecentAttempts attempts={[second, first]} />);
    expect(screen.queryByRole("link", { name: attemptIds.second })).toBeNull();
    fireEvent.pointerLeave(section);
    expect(screen.getByRole("link", { name: attemptIds.second })).toBeInTheDocument();
    expect(screen.getByText("1.4 s")).toBeInTheDocument();

    const link = screen.getByRole("link", { name: attemptIds.second });
    fireEvent.focus(link);
    fireEvent.pointerEnter(section);
    expect(screen.getByText("Paused")).toBeInTheDocument();
    fireEvent.blur(link, { relatedTarget: screen.getByRole("link", { name: attemptIds.first }) });
    expect(screen.getByText("Paused")).toBeInTheDocument();
    fireEvent.blur(link, { relatedTarget: document.body });
    expect(screen.getByText("Paused on hover or focus")).toBeInTheDocument();
  });

  it("explains_an_empty_feed", () => {
    render(<RecentAttempts attempts={[]} />);
    expect(screen.getByText("Finished attempts appear here as they end.")).toBeInTheDocument();
  });
});
