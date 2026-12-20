import {
  ApiError,
  createApiClient,
  fillPath,
  isProblem,
  queryString,
  type ApiClient,
  type ApiPath,
  type ApiSchema,
  type Problem,
} from "./api-client";

const notFound: Problem = {
  type: "urn:luigi:problem:not-found",
  title: "Not found",
  status: 404,
  detail: "no run 01M9WJBPPS7G00000000000001 is stored",
  hint: "check the ID; GET /api/v1/runs lists the stored runs",
};

function jsonResponse(body: unknown, status = 200, contentType = "application/json"): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": contentType } });
}

function clientWith(
  answer: () => Promise<Response>,
  token: string | null = "secret-token",
): { client: ApiClient; fetchMock: ReturnType<typeof vi.fn>; onUnauthorized: () => void } {
  const fetchMock = vi.fn(answer);
  const onUnauthorized = vi.fn();
  const client = createApiClient({
    getToken: () => token,
    onUnauthorized,
    fetchImplementation: fetchMock,
  });
  return { client, fetchMock, onUnauthorized };
}

describe("createApiClient", () => {
  it("api_client_get_sends_the_bearer_token_to_the_same_origin_api", async () => {
    const page = { runs: [], next_cursor: null };
    const { client, fetchMock } = clientWith(() => Promise.resolve(jsonResponse(page)));
    await expect(client.get("/runs", { query: { limit: 5, status: null } })).resolves.toEqual(page);
    expect(fetchMock).toHaveBeenCalledWith("/api/v1/runs?limit=5", {
      method: "GET",
      headers: {
        Accept: "application/json, application/problem+json",
        Authorization: "Bearer secret-token",
      },
      body: undefined,
      credentials: "same-origin",
      signal: undefined,
    });
  });

  it("api_client_get_fills_and_encodes_path_parameters", async () => {
    const { client, fetchMock } = clientWith(() => Promise.resolve(jsonResponse({})));
    await client.get("/catalog/plans/{category}/{plan}", {
      path: { category: "21-ai", plan: "a b/c" },
    });
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/catalog/plans/21-ai/a%20b%2Fc",
      expect.objectContaining({ method: "GET" }),
    );
  });

  it("api_client_post_sends_a_json_body", async () => {
    const { client, fetchMock } = clientWith(() =>
      Promise.resolve(jsonResponse({ run_id: "run" }, 202)),
    );
    const body = { categories: ["21"] } as unknown as ApiSchema<"RunRequest">;
    await client.post("/runs", { body });
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/runs",
      expect.objectContaining({
        method: "POST",
        body: JSON.stringify(body),
        headers: expect.objectContaining({ "Content-Type": "application/json" }) as unknown,
      }),
    );
  });

  it("api_client_get_without_request_options_sends_no_query", async () => {
    const { client, fetchMock } = clientWith(() => Promise.resolve(jsonResponse({ ok: true })));
    await client.get("/health");
    expect(fetchMock).toHaveBeenCalledWith("/api/v1/health", expect.anything());
  });

  it("api_client_error_with_a_problem_keeps_detail_hint_and_kind", async () => {
    const { client } = clientWith(() =>
      Promise.resolve(jsonResponse(notFound, 404, "application/problem+json")),
    );
    const failure = client.get("/runs/{run_id}", { path: { run_id: "unknown" } });
    await expect(failure).rejects.toBeInstanceOf(ApiError);
    await expect(failure).rejects.toMatchObject({
      status: 404,
      message: notFound.detail,
      hint: notFound.hint,
      kind: "not-found",
      problem: notFound,
    });
  });

  it("api_client_error_without_a_problem_body_has_a_generic_message", async () => {
    const { client } = clientWith(() =>
      Promise.resolve(new Response("bad gateway", { status: 502 })),
    );
    const failure = client.get("/health");
    await expect(failure).rejects.toMatchObject({
      status: 502,
      message: "The request failed with status 502.",
      problem: undefined,
    });
    await expect(failure).rejects.toMatchObject({ hint: undefined, kind: undefined });
  });

  it("api_client_on_401_tells_the_session_and_rejects", async () => {
    const unauthenticated = { ...notFound, type: "urn:luigi:problem:unauthenticated", status: 401 };
    const { client, onUnauthorized } = clientWith(() =>
      Promise.resolve(jsonResponse(unauthenticated, 401)),
    );
    await expect(client.get("/session")).rejects.toMatchObject({ status: 401 });
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });

  it("api_client_on_other_errors_keeps_the_token", async () => {
    const { client, onUnauthorized } = clientWith(() =>
      Promise.resolve(jsonResponse(notFound, 404)),
    );
    await expect(client.get("/session")).rejects.toMatchObject({ status: 404 });
    expect(onUnauthorized).not.toHaveBeenCalled();
  });

  it("api_client_without_a_token_asks_for_one_and_sends_nothing", async () => {
    const { client, fetchMock, onUnauthorized } = clientWith(
      () => Promise.resolve(jsonResponse({})),
      null,
    );
    await expect(client.get("/session")).rejects.toMatchObject({ status: 401 });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });

  it("api_client_without_an_unauthorized_handler_still_rejects", async () => {
    const client = createApiClient({
      getToken: () => null,
      fetchImplementation: () => Promise.resolve(jsonResponse({ detail: "x" }, 401)),
    });
    await expect(client.get("/session")).rejects.toMatchObject({ status: 401 });
    const withToken = createApiClient({
      getToken: () => "token",
      fetchImplementation: () => Promise.resolve(jsonResponse({ detail: "x" }, 401)),
    });
    await expect(withToken.get("/session")).rejects.toMatchObject({ status: 401 });
  });

  it("api_client_when_luigi_does_not_answer_says_so", async () => {
    const { client } = clientWith(() => Promise.reject(new TypeError("Failed to fetch")));
    await expect(client.get("/health")).rejects.toMatchObject({
      status: 0,
      message: "Luigi did not answer. Check that `luigi serve` is still running.",
    });
  });

  it("api_client_when_the_caller_aborts_rethrows_the_abort", async () => {
    const controller = new AbortController();
    controller.abort();
    const abort = new DOMException("aborted", "AbortError");
    const { client } = clientWith(() => Promise.reject(abort));
    await expect(client.get("/health", { signal: controller.signal })).rejects.toBe(abort);
  });

  it("api_client_with_a_base_url_prefixes_it", async () => {
    const fetchMock = vi.fn(() => Promise.resolve(jsonResponse({})));
    await createApiClient({
      getToken: () => "token",
      baseUrl: "http://127.0.0.1:7878/api/v1",
      fetchImplementation: fetchMock,
    }).get("/version");
    expect(fetchMock).toHaveBeenCalledWith(
      "http://127.0.0.1:7878/api/v1/version",
      expect.anything(),
    );
  });

  it("api_client_without_a_fetch_uses_the_global_fetch", async () => {
    const globalFetch = vi.fn(() => Promise.resolve(jsonResponse({ ok: true })));
    vi.stubGlobal("fetch", globalFetch);
    await createApiClient({ getToken: () => "token" }).get("/health");
    expect(globalFetch).toHaveBeenCalledWith("/api/v1/health", expect.anything());
    vi.unstubAllGlobals();
  });
});

describe("api client helpers", () => {
  it("is_problem_accepts_only_complete_problems", () => {
    expect(isProblem(notFound)).toBe(true);
    expect(isProblem({ ...notFound, hint: 3 })).toBe(false);
    expect(isProblem({ type: "x", title: "y", status: 1, detail: "z" })).toBe(false);
    expect(isProblem({ type: "x", title: "y", status: "1", detail: "z", hint: "h" })).toBe(false);
    expect(isProblem({ type: "x", title: 2 })).toBe(false);
    expect(isProblem({ type: 1 })).toBe(false);
    expect(isProblem({ type: "x", title: "y", status: 1, detail: 4, hint: "h" })).toBe(false);
    expect(isProblem(null)).toBe(false);
    expect(isProblem("problem")).toBe(false);
  });

  it("fill_path_leaves_templates_without_values_empty", () => {
    expect(fillPath("/runs/{run_id}")).toBe("/runs/");
    expect(fillPath("/runs/{run_id}/events", { run_id: "01J" })).toBe("/runs/01J/events");
  });

  it("query_string_skips_empty_values", () => {
    expect(queryString()).toBe("");
    expect(queryString({ cursor: null, limit: undefined })).toBe("");
    expect(queryString({ include_superseded: true, limit: 2 })).toBe(
      "?include_superseded=true&limit=2",
    );
  });
});

describe("api client types", () => {
  it("api_client_types_follow_the_openapi_document", () => {
    expectTypeOf<"/runs">().toExtend<ApiPath<"get">>();
    expectTypeOf<"/runs">().toExtend<ApiPath<"post">>();
    // The event stream and OpenMetrics text are not JSON calls.
    expectTypeOf<"/runs/{run_id}/events">().not.toExtend<ApiPath<"get">>();
    expectTypeOf<"/metrics">().not.toExtend<ApiPath<"get">>();
    expectTypeOf<"/health">().not.toExtend<ApiPath<"post">>();
    const typedClient = createApiClient({ getToken: () => null });
    expectTypeOf(typedClient.get<"/runs">).returns.toEqualTypeOf<Promise<ApiSchema<"RunPage">>>();
    expectTypeOf(typedClient.post<"/runs">).returns.toEqualTypeOf<
      Promise<ApiSchema<"RunStarted">>
    >();
    // Calls that do not match the document do not compile; this function never runs.
    const neverCalled = () => {
      // @ts-expect-error: a path parameter is required.
      void typedClient.get("/runs/{run_id}");
      // @ts-expect-error: the body is required.
      void typedClient.post("/runs");
      // @ts-expect-error: an unknown query parameter.
      void typedClient.get("/runs", { query: { colour: "red" } });
      // @ts-expect-error: the compare query needs both runs.
      void typedClient.get("/compare", { query: { baseline: "a" } });
      void typedClient.get("/compare", { query: { baseline: "a", candidate: "b" } });
    };
    expectTypeOf(neverCalled).toBeFunction();
  });
});
