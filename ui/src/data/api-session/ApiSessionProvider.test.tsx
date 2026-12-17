import { QueryClientProvider } from "@tanstack/react-query";
import { act, render, renderHook, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";

import { createLuigiQueryClient } from "../query-provider/QueryProvider";
import { ApiSessionProvider, useApiSession } from "./ApiSessionProvider";
import { useApiQuery } from "./use-api-query";
import { useRunEvents } from "./use-run-events";
import { readSessionToken, storeSessionToken } from "./session-token";

const unauthenticated = {
  type: "urn:luigi:problem:unauthenticated",
  title: "A bearer token is required",
  status: 401,
  detail: "the request has no valid bearer token; nothing was read or changed",
  hint: "send the token",
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function wrapperWith(fetchImplementation: typeof fetch) {
  const queryClient = createLuigiQueryClient();
  function Wrapper({ children }: { children: ReactNode }) {
    return (
      <QueryClientProvider client={queryClient}>
        <ApiSessionProvider fetchImplementation={fetchImplementation}>
          {children}
        </ApiSessionProvider>
      </QueryClientProvider>
    );
  }
  return { Wrapper, queryClient };
}

describe("ApiSessionProvider", () => {
  it("api_session_without_a_token_is_missing_and_connects_with_a_checked_token", async () => {
    const fetchMock = vi.fn<typeof fetch>(() => Promise.resolve(jsonResponse({ user: "local" })));
    const { Wrapper } = wrapperWith(fetchMock);
    const { result } = renderHook(useApiSession, { wrapper: Wrapper });
    expect(result.current.status).toBe("missing");
    let outcome: Awaited<ReturnType<typeof result.current.connect>> | undefined;
    await act(async () => {
      outcome = await result.current.connect("  checked-token  ");
    });
    expect(outcome).toEqual({ accepted: true });
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/session",
      expect.objectContaining({
        headers: expect.objectContaining({ Authorization: "Bearer checked-token" }) as unknown,
      }),
    );
    expect(result.current.status).toBe("ready");
    expect(readSessionToken()).toBe("checked-token");
    act(() => {
      result.current.disconnect();
    });
    expect(result.current.status).toBe("missing");
  });

  it("api_session_connect_reports_a_rejected_unreachable_or_failed_check", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(unauthenticated, 401))
      .mockRejectedValueOnce(new TypeError("Failed to fetch"))
      .mockResolvedValueOnce(
        jsonResponse({ ...unauthenticated, status: 503, detail: "not ready", hint: "wait" }, 503),
      )
      .mockResolvedValueOnce(new Response("oops", { status: 500 }))
      .mockImplementationOnce(() => {
        throw new Error("unexpected");
      });
    const { Wrapper } = wrapperWith(fetchMock);
    const { result } = renderHook(useApiSession, { wrapper: Wrapper });
    await expect(result.current.connect("wrong")).resolves.toMatchObject({
      accepted: false,
      reason: "rejected",
    });
    await expect(result.current.connect("token")).resolves.toMatchObject({
      reason: "unreachable",
      message: "Luigi did not answer. Check that `luigi serve` is still running.",
    });
    await expect(result.current.connect("token")).resolves.toMatchObject({
      reason: "failed",
      message: "not ready. wait.",
    });
    await expect(result.current.connect("token")).resolves.toMatchObject({
      reason: "failed",
      message: "The request failed with status 500.",
    });
    await expect(result.current.connect("token")).resolves.toMatchObject({
      reason: "unreachable",
    });
    expect(readSessionToken()).toBeNull();
  });

  it("api_session_connect_with_a_non_api_error_says_it_could_not_check", async () => {
    const { Wrapper } = wrapperWith(() => Promise.resolve(jsonResponse({})));
    const { result } = renderHook(useApiSession, { wrapper: Wrapper });
    vi.spyOn(Response.prototype, "json").mockRejectedValueOnce(new Error("broken body"));
    await expect(result.current.connect("token")).resolves.toEqual({
      accepted: false,
      reason: "failed",
      message: "The token could not be checked.",
    });
  });

  it("api_session_on_401_forgets_the_token_and_is_rejected", async () => {
    storeSessionToken("old-token");
    const { Wrapper, queryClient } = wrapperWith(() =>
      Promise.resolve(jsonResponse(unauthenticated, 401)),
    );
    queryClient.setQueryData(["cached"], 1);
    const { result } = renderHook(useApiSession, { wrapper: Wrapper });
    expect(result.current.status).toBe("ready");
    await act(async () => {
      await expect(result.current.client.get("/runs")).rejects.toMatchObject({ status: 401 });
    });
    expect(result.current.status).toBe("rejected");
    expect(readSessionToken()).toBeNull();
    expect(queryClient.getQueryData(["cached"])).toBeUndefined();
    // A second 401 without a token keeps the state.
    act(() => {
      result.current.handleUnauthorized();
    });
    expect(result.current.status).toBe("rejected");
  });

  it("use_api_session_outside_the_provider_throws", () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    expect(() => renderHook(useApiSession)).toThrow(/ApiSessionProvider/);
  });

  it("api_session_before_hydration_is_unknown", async () => {
    const { renderToString } = await import("react-dom/server");
    function Probe() {
      return <span>{useApiSession().status}</span>;
    }
    const { Wrapper } = wrapperWith(vi.fn<typeof fetch>());
    expect(
      renderToString(
        <Wrapper>
          <Probe />
        </Wrapper>,
      ),
    ).toContain("unknown");
  });
});

describe("useApiQuery", () => {
  it("use_api_query_reads_a_typed_path_once_the_session_is_ready", async () => {
    storeSessionToken("token");
    const fetchMock = vi.fn<typeof fetch>(() =>
      Promise.resolve(jsonResponse({ luigi: "0.6.0", api: "1" })),
    );
    const { Wrapper } = wrapperWith(fetchMock);
    function Version() {
      const version = useApiQuery("/version");
      const runs = useApiQuery("/runs", { query: { limit: 1 } });
      return (
        <span>
          {version.isSuccess ? "loaded" : "loading"} {runs.status}
        </span>
      );
    }
    render(
      <Wrapper>
        <Version />
      </Wrapper>,
    );
    await waitFor(() => {
      expect(screen.getByText(/^loaded/)).toBeInTheDocument();
    });
    expect(fetchMock).toHaveBeenCalledWith("/api/v1/version", expect.anything());
    expect(fetchMock).toHaveBeenCalledWith("/api/v1/runs?limit=1", expect.anything());
  });

  it("use_api_query_without_a_token_does_not_fetch", () => {
    const fetchMock = vi.fn<typeof fetch>();
    const { Wrapper } = wrapperWith(fetchMock);
    const { result } = renderHook(() => useApiQuery("/health"), { wrapper: Wrapper });
    expect(result.current.fetchStatus).toBe("idle");
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("useRunEvents", () => {
  it("use_run_events_streams_with_the_token_in_a_header", async () => {
    storeSessionToken("stream-token");
    const encoder = new TextEncoder();
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(
          encoder.encode(
            'id: 3\nevent: completed\ndata: {"event":"completed","status":"completed","finished_at":"2026-12-17T10:00:00Z"}\n\n',
          ),
        );
        controller.close();
      },
    });
    const fetchMock = vi.fn<typeof fetch>(() =>
      Promise.resolve(new Response(body, { headers: { "Content-Type": "text/event-stream" } })),
    );
    const { Wrapper } = wrapperWith(fetchMock);
    const onBatch = vi.fn();
    const { result } = renderHook(() => useRunEvents({ runId: "01 J", onBatch }), {
      wrapper: Wrapper,
    });
    await waitFor(() => {
      expect(result.current.status).toBe("closed");
    });
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/runs/01%20J/events",
      expect.objectContaining({
        headers: { Accept: "text/event-stream", Authorization: "Bearer stream-token" },
      }),
    );
    await waitFor(() => {
      expect(onBatch).toHaveBeenCalledWith([
        expect.objectContaining({ name: "completed" }) as unknown,
      ]);
    });
  });

  it("use_run_events_without_a_run_or_token_stays_idle", () => {
    const fetchMock = vi.fn<typeof fetch>();
    const { Wrapper } = wrapperWith(fetchMock);
    const { result } = renderHook(() => useRunEvents({ runId: "01", onBatch: vi.fn() }), {
      wrapper: Wrapper,
    });
    expect(result.current.status).toBe("idle");
    storeSessionToken("token");
    const { result: withoutRun } = renderHook(
      () => useRunEvents({ runId: null, onBatch: vi.fn() }),
      { wrapper: Wrapper },
    );
    expect(withoutRun.current.status).toBe("idle");
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
