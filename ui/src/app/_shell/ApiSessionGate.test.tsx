import { QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { renderToString } from "react-dom/server";

import { ApiSessionProvider, useApiSession } from "@/data/api-session/ApiSessionProvider";
import { readSessionToken, storeSessionToken } from "@/data/api-session/session-token";
import { createLuigiQueryClient } from "@/data/query-provider/QueryProvider";

import { ApiSessionGate } from "./ApiSessionGate";

// The lazily loaded modules are imported up front, so a test waits on its data, never on module
// loading, whose time depends on the machine's load.
import "@/components/token-entry/TokenEntry";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const unauthenticated = {
  type: "urn:luigi:problem:unauthenticated",
  title: "A bearer token is required",
  status: 401,
  detail: "no valid bearer token",
  hint: "send the token",
};

function Session({ children, fetchMock }: { children: ReactNode; fetchMock: typeof fetch }) {
  return (
    <QueryClientProvider client={createLuigiQueryClient()}>
      <ApiSessionProvider fetchImplementation={fetchMock}>{children}</ApiSessionProvider>
    </QueryClientProvider>
  );
}

function ForgetButton() {
  const session = useApiSession();
  return (
    <button type="button" onClick={session.handleUnauthorized}>
      Simulate 401
    </button>
  );
}

describe("ApiSessionGate", () => {
  it("api_session_gate_asks_for_the_token_and_shows_the_page_once_accepted", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(unauthenticated, 401))
      .mockResolvedValueOnce(jsonResponse({ user: "local" }));
    render(
      <Session fetchMock={fetchMock}>
        <ApiSessionGate>
          <h1>Runs</h1>
          <ForgetButton />
        </ApiSessionGate>
      </Session>,
    );
    expect(
      await screen.findByRole("heading", { level: 1, name: "Connect to Luigi" }),
    ).toBeInTheDocument();
    const field = screen.getByLabelText("API token");
    await userEvent.type(field, "wrong-token{Enter}");
    expect(await screen.findByText(/Luigi did not accept this token/)).toBeInTheDocument();
    expect(readSessionToken()).toBeNull();
    await userEvent.clear(field);
    await userEvent.type(field, "right-token{Enter}");
    expect(await screen.findByRole("heading", { level: 1, name: "Runs" })).toBeInTheDocument();
    expect(readSessionToken()).toBe("right-token");
    await userEvent.click(screen.getByRole("button", { name: "Simulate 401" }));
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Luigi no longer accepts the token",
    );
  });

  it("api_session_gate_with_a_stored_token_shows_the_page", () => {
    act(() => {
      storeSessionToken("stored");
    });
    render(
      <Session fetchMock={vi.fn<typeof fetch>()}>
        <ApiSessionGate>
          <h1>Overview</h1>
        </ApiSessionGate>
      </Session>,
    );
    expect(screen.getByRole("heading", { level: 1, name: "Overview" })).toBeInTheDocument();
  });

  it("api_session_gate_in_the_static_prerender_shows_nothing", () => {
    const html = renderToString(
      <Session fetchMock={vi.fn<typeof fetch>()}>
        <ApiSessionGate>
          <h1>Overview</h1>
        </ApiSessionGate>
      </Session>,
    );
    expect(html).not.toContain("Overview");
    expect(html).not.toContain("Connect to Luigi");
  });
});
