import { useQueryClient } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";

import { createLuigiQueryClient, QueryProvider } from "./QueryProvider";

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

  it("query_client_defaults_retry_once_without_focus_refetch", () => {
    const queries = createLuigiQueryClient().getDefaultOptions().queries;
    expect(queries?.retry).toBe(1);
    expect(queries?.refetchOnWindowFocus).toBe(false);
  });
});
