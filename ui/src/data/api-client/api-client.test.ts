import { ApiError, createApiClient } from "./api-client";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("createApiClient", () => {
  it("api_client_get_json_returns_the_parsed_body", async () => {
    const fetchImplementation = vi.fn(() => Promise.resolve(jsonResponse({ runs: [] })));
    const client = createApiClient({ baseUrl: "http://127.0.0.1:7878", fetchImplementation });
    await expect(client.getJson<{ runs: unknown[] }>("/api/runs")).resolves.toStrictEqual({
      runs: [],
    });
    expect(fetchImplementation).toHaveBeenCalledWith("http://127.0.0.1:7878/api/runs", {
      method: "GET",
      headers: { Accept: "application/json" },
      credentials: "same-origin",
      signal: undefined,
    });
  });

  it("api_client_error_with_engine_message_keeps_message_and_hint", async () => {
    const client = createApiClient({
      fetchImplementation: () =>
        Promise.resolve(
          jsonResponse({ message: "No run with this ID is stored.", hint: "See all runs." }, 404),
        ),
    });
    const failure = client.getJson("/api/runs/unknown");
    await expect(failure).rejects.toBeInstanceOf(ApiError);
    await expect(failure).rejects.toMatchObject({
      status: 404,
      message: "No run with this ID is stored.",
      hint: "See all runs.",
    });
  });

  it("api_client_error_without_json_body_has_a_generic_message", async () => {
    const client = createApiClient({
      fetchImplementation: () => Promise.resolve(new Response("bad gateway", { status: 502 })),
    });
    await expect(client.getJson("/api/health")).rejects.toMatchObject({
      status: 502,
      message: "The request failed with status 502.",
      hint: undefined,
    });
  });

  it("api_client_error_with_unexpected_fields_has_a_generic_message", async () => {
    const client = createApiClient({
      fetchImplementation: () => Promise.resolve(jsonResponse({ message: 42, hint: false }, 500)),
    });
    await expect(client.getJson("/api/health")).rejects.toMatchObject({
      message: "The request failed with status 500.",
    });
  });

  it("api_client_without_options_uses_the_global_fetch_on_the_same_origin", async () => {
    const globalFetch = vi.fn(() => Promise.resolve(jsonResponse({ ok: true })));
    vi.stubGlobal("fetch", globalFetch);
    await createApiClient().getJson("/api/health");
    expect(globalFetch).toHaveBeenCalledWith(
      "/api/health",
      expect.objectContaining({ method: "GET" }),
    );
    vi.unstubAllGlobals();
  });
});
