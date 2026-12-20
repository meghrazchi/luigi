import { render, screen } from "@testing-library/react";

import { ApiError } from "@/data/api-client/api-client";
import { liveRefusedProblem } from "@/test-support/catalog-targets/fixtures";

import { isLiveRefused, ProblemState } from "./ProblemState";

describe("ProblemState", () => {
  it("problem_state_without_a_problem_body_explains_how_to_fix", () => {
    render(<ProblemState title="Nothing read" error={new ApiError(0, "Luigi did not answer.")} />);
    expect(screen.getByText("Luigi did not answer.")).toBeInTheDocument();
    expect(
      screen.getByText(/How to fix: Check that luigi serve is still running/),
    ).toBeInTheDocument();
  });

  it("live_refused_is_recognised_by_its_kind", () => {
    expect(isLiveRefused(new ApiError(403, "no", liveRefusedProblem))).toBe(true);
    expect(isLiveRefused(new ApiError(500, "no"))).toBe(false);
    expect(isLiveRefused(null)).toBe(false);
  });
});
