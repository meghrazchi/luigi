import { act, render, screen } from "@testing-library/react";

import { Skeleton } from "./Skeleton";

describe("Skeleton", () => {
  it("skeleton_shows_the_block_only_after_the_delay", () => {
    vi.useFakeTimers();
    render(<Skeleton label="Loading runs" className="h-24" />);
    expect(screen.getByRole("status")).toHaveTextContent("Loading runs");
    expect(screen.queryByTestId("skeleton-block")).toBeNull();
    act(() => {
      vi.advanceTimersByTime(300);
    });
    expect(screen.getByTestId("skeleton-block")).toBeInTheDocument();
    vi.useRealTimers();
  });

  it("skeleton_without_delay_shows_the_block_at_once", () => {
    render(<Skeleton label="Loading chart" delayMs={0} />);
    expect(screen.getByTestId("skeleton-block")).toBeInTheDocument();
  });
});
