import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { UseQueryResult } from "@tanstack/react-query";

import { ApiError } from "@/data/api-client/api-client";

import { describeApiError, QueryView } from "./query-view";

function failedQuery(error: ApiError, refetch = vi.fn()) {
  return { error, data: undefined, refetch } as unknown as UseQueryResult<string, ApiError>;
}

describe("QueryView", () => {
  it("errors_without_a_hint_get_a_fix", () => {
    expect(describeApiError(new ApiError(0, "Luigi did not answer."))).toEqual({
      reason: "Luigi did not answer.",
      fix: "Start `luigi serve` again, then try again.",
    });
    expect(describeApiError(new ApiError(500, "Failed.")).fix).toMatch(/luigi doctor/);
  });

  it("offers_try_again_and_shows_data", async () => {
    const refetch = vi.fn();
    const { rerender } = render(
      <QueryView
        query={failedQuery(new ApiError(500, "Failed."), refetch)}
        loadingLabel="Loading"
        errorTitle="Broken"
      >
        {(data) => data}
      </QueryView>,
    );
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(refetch).toHaveBeenCalledTimes(1);
    rerender(
      <QueryView
        query={failedQuery(new ApiError(403, "Forbidden."))}
        loadingLabel="Loading"
        errorTitle="Broken"
      >
        {(data) => data}
      </QueryView>,
    );
    expect(screen.getByRole("heading", { name: "Broken" })).toBeInTheDocument();
    rerender(
      <QueryView
        query={{ error: null, data: "ready" } as unknown as UseQueryResult<string, ApiError>}
        loadingLabel="Loading"
        errorTitle="Broken"
      >
        {(data) => data}
      </QueryView>,
    );
    expect(screen.getByText("ready")).toBeInTheDocument();
  });
});
