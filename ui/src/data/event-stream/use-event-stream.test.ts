import { act, renderHook } from "@testing-library/react";

import { FakeEventSource, ManualFrameScheduler } from "@/test-support/fake-event-source";

import { useEventStream } from "./use-event-stream";

interface ProgressEvent {
  finished: number;
}

function parseProgress(data: string): ProgressEvent | undefined {
  const parsed = JSON.parse(data) as Partial<ProgressEvent>;
  return typeof parsed.finished === "number" ? { finished: parsed.finished } : undefined;
}

function setup(url: string | null = "/api/runs/01M9/events") {
  const sources: FakeEventSource[] = [];
  const scheduler = new ManualFrameScheduler();
  const onBatch = vi.fn();
  const hook = renderHook(
    ({ streamUrl }: { streamUrl: string | null }) =>
      useEventStream<ProgressEvent>({
        url: streamUrl,
        parse: parseProgress,
        onBatch,
        scheduler,
        createEventSource: (sourceUrl) => {
          const source = new FakeEventSource(sourceUrl);
          sources.push(source);
          return source;
        },
      }),
    { initialProps: { streamUrl: url } },
  );
  return { hook, sources, scheduler, onBatch };
}

describe("useEventStream", () => {
  it("event_stream_batches_a_burst_of_events_into_one_frame", () => {
    const { hook, sources, scheduler, onBatch } = setup();
    const [source] = sources;
    expect(source?.url).toBe("/api/runs/01M9/events");
    expect(hook.result.current.status).toBe("connecting");
    act(() => {
      source!.emit("open");
    });
    expect(hook.result.current.status).toBe("open");
    act(() => {
      for (let finished = 1; finished <= 1000; finished += 1) {
        source!.emit("message", JSON.stringify({ finished }));
      }
    });
    expect(onBatch).not.toHaveBeenCalled();
    act(() => {
      scheduler.runFrame();
    });
    expect(onBatch).toHaveBeenCalledOnce();
    expect(onBatch.mock.calls[0]?.[0]).toHaveLength(1000);
    expect(hook.result.current.lastUpdateAt).toBeTypeOf("number");
  });

  it("event_stream_drops_events_that_do_not_parse", () => {
    const { sources, scheduler, onBatch } = setup();
    act(() => {
      sources[0]!.emit("message", "not json");
      sources[0]!.emit("message", JSON.stringify({ other: 1 }));
      sources[0]!.emit("message", JSON.stringify({ finished: 3 }));
      scheduler.runFrame();
    });
    expect(onBatch).toHaveBeenCalledExactlyOnceWith([{ finished: 3 }]);
  });

  it("event_stream_error_while_open_is_reconnecting_and_closed_is_closed", () => {
    const { hook, sources } = setup();
    act(() => {
      sources[0]!.emit("open");
      sources[0]!.emit("error");
    });
    expect(hook.result.current.status).toBe("reconnecting");
    act(() => {
      sources[0]!.readyState = 2;
      sources[0]!.emit("error");
    });
    expect(hook.result.current.status).toBe("closed");
  });

  it("event_stream_unmounted_closes_the_source_and_removes_listeners", () => {
    const { hook, sources, scheduler } = setup();
    act(() => {
      sources[0]!.emit("message", JSON.stringify({ finished: 1 }));
    });
    hook.unmount();
    expect(sources[0]!.closed).toBe(true);
    expect(sources[0]!.listenerCount("message")).toBe(0);
    expect(scheduler.pendingFrames).toBe(0);
  });

  it("event_stream_without_url_stays_idle_and_opens_when_given_one", () => {
    const { hook, sources } = setup(null);
    expect(hook.result.current.status).toBe("idle");
    expect(sources).toHaveLength(0);
    hook.rerender({ streamUrl: "/api/runs/02/events" });
    expect(sources).toHaveLength(1);
    expect(hook.result.current.status).toBe("connecting");
  });

  it("event_stream_default_factory_uses_the_browser_event_source", () => {
    const constructed: string[] = [];
    class BrowserEventSourceStub extends FakeEventSource {
      constructor(url: string) {
        super(url);
        constructed.push(url);
      }
    }
    vi.stubGlobal("EventSource", BrowserEventSourceStub);
    const { unmount } = renderHook(() =>
      useEventStream<ProgressEvent>({
        url: "/api/events",
        parse: parseProgress,
        onBatch: vi.fn(),
        eventName: "progress",
      }),
    );
    expect(constructed).toStrictEqual(["/api/events"]);
    unmount();
    vi.unstubAllGlobals();
  });
});
