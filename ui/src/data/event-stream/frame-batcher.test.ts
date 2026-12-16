import { ManualFrameScheduler } from "@/test-support/fake-event-source";

import { browserFrameScheduler, createFrameBatcher } from "./frame-batcher";

describe("createFrameBatcher", () => {
  it("frame_batcher_applies_all_events_of_a_frame_once_in_order", () => {
    const scheduler = new ManualFrameScheduler();
    const apply = vi.fn();
    const batcher = createFrameBatcher<number>(apply, { scheduler });
    batcher.push(1);
    batcher.push(2);
    batcher.push(3);
    expect(scheduler.pendingFrames).toBe(1);
    expect(apply).not.toHaveBeenCalled();
    scheduler.runFrame();
    expect(apply).toHaveBeenCalledExactlyOnceWith([1, 2, 3]);
  });

  it("frame_batcher_with_min_interval_waits_until_the_interval_passed", () => {
    const scheduler = new ManualFrameScheduler();
    const apply = vi.fn();
    const batcher = createFrameBatcher<string>(apply, { scheduler, minIntervalMs: 250 });
    batcher.push("first");
    scheduler.runFrame();
    expect(apply).toHaveBeenCalledTimes(1);
    batcher.push("second");
    batcher.push("third");
    for (let frame = 0; frame < 14; frame += 1) {
      scheduler.runFrame();
    }
    expect(apply).toHaveBeenCalledTimes(1);
    scheduler.runFrame();
    scheduler.runFrame();
    expect(apply).toHaveBeenCalledTimes(2);
    expect(apply).toHaveBeenLastCalledWith(["second", "third"]);
  });

  it("frame_batcher_disposed_cancels_the_pending_frame_and_drops_the_queue", () => {
    const scheduler = new ManualFrameScheduler();
    const apply = vi.fn();
    const batcher = createFrameBatcher<number>(apply, { scheduler });
    batcher.push(1);
    batcher.dispose();
    expect(scheduler.pendingFrames).toBe(0);
    scheduler.runFrame();
    expect(apply).not.toHaveBeenCalled();
    batcher.dispose();
  });

  it("frame_batcher_defaults_to_browser_animation_frames", () => {
    const requestFrame = vi
      .spyOn(window, "requestAnimationFrame")
      .mockImplementation((callback) => {
        callback(0);
        return 7;
      });
    const apply = vi.fn();
    createFrameBatcher<number>(apply).push(5);
    expect(requestFrame).toHaveBeenCalledOnce();
    expect(apply).toHaveBeenCalledWith([5]);
  });

  it("browser_frame_scheduler_uses_window_and_performance", () => {
    const cancelFrame = vi
      .spyOn(window, "cancelAnimationFrame")
      .mockImplementation(() => undefined);
    browserFrameScheduler.cancelFrame(3);
    expect(cancelFrame).toHaveBeenCalledWith(3);
    expect(browserFrameScheduler.now()).toBeGreaterThanOrEqual(0);
  });
});
