import {
  createFetchEventSource,
  streamClosed,
  streamConnecting,
  streamOpen,
  type FetchEventSourceOptions,
} from "./fetch-event-source";

/** A response body the test writes to by hand. */
function controlledStream() {
  const encoder = new TextEncoder();
  let streamController!: ReadableStreamDefaultController<Uint8Array>;
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      streamController = controller;
    },
  });
  return {
    response: new Response(body, {
      status: 200,
      headers: { "Content-Type": "text/event-stream" },
    }),
    write(text: string) {
      streamController.enqueue(encoder.encode(text));
    },
    end() {
      streamController.close();
    },
    fail() {
      streamController.error(new TypeError("network"));
    },
  };
}

/** Lets pending promises (fetch, reads) settle. */
async function settle(): Promise<void> {
  for (let round = 0; round < 10; round += 1) {
    await Promise.resolve();
  }
  await new Promise((resolve) => {
    setTimeout(resolve, 0);
  });
}

function record(source: ReturnType<typeof createFetchEventSource>, names: string[]) {
  const received: { type: string; data: string; lastEventId: string; readyState: number }[] = [];
  names.forEach((name) => {
    source.addEventListener(name, (event) => {
      received.push({
        type: event.type,
        data: event.data,
        lastEventId: event.lastEventId,
        readyState: source.readyState,
      });
    });
  });
  return received;
}

function open(fetchImplementation: typeof fetch, extra: Partial<FetchEventSourceOptions> = {}) {
  const onUnauthorized = vi.fn();
  const source = createFetchEventSource("/api/v1/runs/01/events", {
    getToken: () => "secret-token",
    onUnauthorized,
    terminalEvents: ["completed"],
    fetchImplementation,
    ...extra,
  });
  return { source, onUnauthorized };
}

describe("createFetchEventSource", () => {
  it("fetch_event_source_sends_the_token_as_a_header_and_parses_named_events", async () => {
    const stream = controlledStream();
    const fetchMock = vi.fn(() => Promise.resolve(stream.response));
    const { source } = open(fetchMock);
    const received = record(source, ["open", "snapshot", "message", "error"]);
    expect(source.readyState).toBe(streamConnecting);
    await settle();
    expect(fetchMock).toHaveBeenCalledWith("/api/v1/runs/01/events", {
      headers: { Accept: "text/event-stream", Authorization: "Bearer secret-token" },
      credentials: "same-origin",
      cache: "no-store",
      signal: expect.any(AbortSignal) as unknown,
    });
    expect(source.readyState).toBe(streamOpen);
    stream.write(': keep-alive\n\nid: 4\nevent: snapshot\ndata: {"a":\ndata:1}\n\n');
    stream.write("data: plain\r\n\r\nevent: snapshot\n\nretry\nfield-without-value\n");
    await settle();
    expect(received).toStrictEqual([
      { type: "open", data: "", lastEventId: "", readyState: streamOpen },
      { type: "snapshot", data: '{"a":\n1}', lastEventId: "4", readyState: streamOpen },
      { type: "message", data: "plain", lastEventId: "4", readyState: streamOpen },
    ]);
    source.close();
    await settle();
    expect(source.readyState).toBe(streamClosed);
    // Closing is not an error and does not reconnect.
    expect(received.map((event) => event.type)).not.toContain("error");
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("fetch_event_source_joins_a_crlf_split_across_chunks", async () => {
    const stream = controlledStream();
    const { source } = open(() => Promise.resolve(stream.response));
    const received = record(source, ["message"]);
    await settle();
    stream.write("data: one\r");
    await settle();
    stream.write("\n\r\n");
    await settle();
    expect(received.map((event) => event.data)).toStrictEqual(["one"]);
    source.close();
  });

  it("fetch_event_source_reconnects_with_last_event_id_after_a_drop", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const first = controlledStream();
    const second = controlledStream();
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(first.response)
      .mockResolvedValueOnce(second.response);
    const { source } = open(fetchMock);
    const received = record(source, ["error", "open"]);
    await vi.advanceTimersByTimeAsync(0);
    first.write("id: 7\nretry: 1000\ndata: x\n\nid: bad\0id\n\n");
    first.end();
    await vi.advanceTimersByTimeAsync(0);
    expect(source.readyState).toBe(streamConnecting);
    expect(received.at(-1)).toMatchObject({ type: "error", readyState: streamConnecting });
    await vi.advanceTimersByTimeAsync(1000);
    expect(fetchMock).toHaveBeenLastCalledWith(
      "/api/v1/runs/01/events",
      expect.objectContaining({
        headers: {
          Accept: "text/event-stream",
          Authorization: "Bearer secret-token",
          "Last-Event-ID": "7",
        },
      }) as unknown,
    );
    expect(source.readyState).toBe(streamOpen);
    second.fail();
    await vi.advanceTimersByTimeAsync(0);
    expect(source.readyState).toBe(streamConnecting);
    source.close();
    await vi.advanceTimersByTimeAsync(5000);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    vi.useRealTimers();
  });

  it("fetch_event_source_after_a_terminal_event_closes_for_good", async () => {
    const stream = controlledStream();
    const fetchMock = vi.fn(() => Promise.resolve(stream.response));
    const { source } = open(fetchMock);
    const received = record(source, ["completed", "error"]);
    await settle();
    stream.write("event: completed\ndata: {}\n\n");
    stream.end();
    await settle();
    expect(received.map((event) => [event.type, event.readyState])).toStrictEqual([
      ["completed", streamOpen],
      ["error", streamClosed],
    ]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("fetch_event_source_on_401_tells_the_session_and_closes", async () => {
    const { source, onUnauthorized } = open(() =>
      Promise.resolve(new Response("{}", { status: 401 })),
    );
    const received = record(source, ["error"]);
    await settle();
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
    expect(source.readyState).toBe(streamClosed);
    expect(received).toHaveLength(1);
  });

  it("fetch_event_source_without_a_token_closes_without_a_request", async () => {
    const fetchMock = vi.fn<typeof fetch>();
    const { source, onUnauthorized } = open(fetchMock, { getToken: () => null });
    await settle();
    expect(fetchMock).not.toHaveBeenCalled();
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
    expect(source.readyState).toBe(streamClosed);
  });

  it("fetch_event_source_without_handlers_still_closes_on_401", async () => {
    const source = createFetchEventSource("/events", {
      getToken: () => null,
      fetchImplementation: vi.fn<typeof fetch>(),
    });
    await settle();
    expect(source.readyState).toBe(streamClosed);
    const withToken = createFetchEventSource("/events", {
      getToken: () => "token",
      fetchImplementation: () => Promise.resolve(new Response("{}", { status: 401 })),
    });
    await settle();
    expect(withToken.readyState).toBe(streamClosed);
  });

  it("fetch_event_source_retries_a_busy_server_and_closes_on_a_refusal", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(new Response("{}", { status: 429 }))
      .mockResolvedValueOnce(new Response(null, { status: 200 }));
    const { source } = open(fetchMock);
    await vi.advanceTimersByTimeAsync(0);
    expect(source.readyState).toBe(streamConnecting);
    await vi.advanceTimersByTimeAsync(3000);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    // A 200 without a body cannot be read: a refusal like a 404.
    expect(source.readyState).toBe(streamClosed);
    vi.useRealTimers();
  });

  it("fetch_event_source_closed_before_connecting_sends_nothing", async () => {
    const fetchMock = vi.fn<typeof fetch>();
    const { source } = open(fetchMock);
    const listener = vi.fn();
    source.addEventListener("error", listener);
    source.removeEventListener("error", listener);
    source.removeEventListener("never-added", listener);
    source.close();
    await settle();
    expect(fetchMock).not.toHaveBeenCalled();
    expect(listener).not.toHaveBeenCalled();
  });

  it("fetch_event_source_without_a_fetch_uses_the_global_fetch", async () => {
    const globalFetch = vi.fn(() => Promise.resolve(new Response("{}", { status: 404 })));
    vi.stubGlobal("fetch", globalFetch);
    const source = createFetchEventSource("/events", { getToken: () => "token" });
    await settle();
    expect(globalFetch).toHaveBeenCalledTimes(1);
    expect(source.readyState).toBe(streamClosed);
    vi.unstubAllGlobals();
  });
});
