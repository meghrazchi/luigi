import { useQueryClient } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";

import { ApiError } from "../api-client/api-client";
import { createLuigiQueryClient, QueryProvider, shouldRetry } from "./QueryProvider";

function StaleTimeProbe() {
  const queryClient = useQueryClient();
  return <span>{String(queryClient.getDefaultOptions().queries?.staleTime)}</span>;
}

describe("QueryProvider", () => {
  it("query_provider_gives_children_the_luigi_defaults", () => {
    render(
      <QueryProvider>
        <StaleTimeProbe />
      </QueryProvider>,
    );
    expect(screen.getByText("30000")).toBeInTheDocument();
  });

  it("query_client_defaults_retry_reads_once_without_focus_refetch", () => {
    const defaults = createLuigiQueryClient().getDefaultOptions();
    expect(defaults.queries?.retry).toBe(shouldRetry);
    expect(defaults.queries?.refetchOnWindowFocus).toBe(false);
    expect(defaults.mutations?.retry).toBe(false);
  });

  it("should_retry_only_network_and_server_errors_once", () => {
    expect(shouldRetry(0, new TypeError("network"))).toBe(true);
    expect(shouldRetry(0, new ApiError(0, "no answer"))).toBe(true);
    expect(shouldRetry(0, new ApiError(503, "unavailable"))).toBe(true);
    expect(shouldRetry(0, new ApiError(401, "unauthenticated"))).toBe(false);
    expect(shouldRetry(0, new ApiError(404, "not found"))).toBe(false);
    expect(shouldRetry(1, new ApiError(503, "unavailable"))).toBe(false);
  });
});
