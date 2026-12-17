import { render, screen } from "@testing-library/react";

import { ApiError } from "@/data/api-client/api-client";

import { QueryProblem } from "./QueryProblem";

describe("QueryProblem", () => {
  it("query_problem_names_unreachable_permission_and_other_problems", () => {
    const { rerender } = render(
      <QueryProblem
        subject="The audit log"
        error={new ApiError(0, "no answer")}
        onRetry={vi.fn()}
      />,
    );
    expect(screen.getByRole("alert")).toHaveTextContent("Luigi's server isn't responding");
    rerender(
      <QueryProblem
        subject="The audit log"
        error={new ApiError(403, "forbidden")}
        onRetry={vi.fn()}
        requiredRole="admin"
        capability="read the audit log"
      />,
    );
    expect(screen.getByText(/role to read the audit log/)).toBeInTheDocument();
    rerender(
      <QueryProblem
        subject="The audit log"
        error={new ApiError(403, "forbidden")}
        onRetry={vi.fn()}
      />,
    );
    expect(screen.getByText("viewer")).toBeInTheDocument();
    rerender(
      <QueryProblem subject="The audit log" error={new ApiError(500, "boom")} onRetry={vi.fn()} />,
    );
    expect(screen.getByRole("alert")).toHaveTextContent("How to fix: try again in a moment.");
  });
});
