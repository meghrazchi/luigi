import { act, renderHook } from "@testing-library/react";
import { renderToString } from "react-dom/server";

import { useDelayedVisibility } from "./use-delayed-visibility";
import { usePrefersReducedMotion } from "./use-prefers-reduced-motion";
import { useRevealedOnce } from "./use-revealed-once";

describe("useDelayedVisibility", () => {
  it("delayed_visibility_becomes_visible_after_the_delay", () => {
    vi.useFakeTimers();
    const { result, unmount } = renderHook(() => useDelayedVisibility(300));
    expect(result.current).toBe(false);
    act(() => {
      vi.advanceTimersByTime(300);
    });
    expect(result.current).toBe(true);
    unmount();
    vi.useRealTimers();
  });

  it("delayed_visibility_with_zero_delay_is_visible_at_once", () => {
    const { result } = renderHook(() => useDelayedVisibility(0));
    expect(result.current).toBe(true);
  });
});

describe("usePrefersReducedMotion", () => {
  function stubMatchMedia(matches: boolean) {
    const listeners = new Set<() => void>();
    const stub = vi.fn((query: string) => ({
      matches,
      media: query,
      addEventListener: (_type: string, listener: () => void) => listeners.add(listener),
      removeEventListener: (_type: string, listener: () => void) => listeners.delete(listener),
    }));
    vi.stubGlobal("matchMedia", stub);
    return listeners;
  }

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("reduced_motion_preference_set_returns_true", () => {
    const listeners = stubMatchMedia(true);
    const { result, unmount } = renderHook(() => usePrefersReducedMotion());
    expect(result.current).toBe(true);
    expect(listeners.size).toBe(1);
    unmount();
    expect(listeners.size).toBe(0);
  });

  it("reduced_motion_preference_unset_returns_false", () => {
    stubMatchMedia(false);
    const { result } = renderHook(() => usePrefersReducedMotion());
    expect(result.current).toBe(false);
  });

  it("reduced_motion_on_the_server_assumes_reduced", () => {
    function Probe() {
      return <span>{usePrefersReducedMotion() ? "reduced" : "full"}</span>;
    }
    expect(renderToString(<Probe />)).toContain("reduced");
  });
});

describe("useRevealedOnce", () => {
  it("revealed_once_stays_true_after_the_first_ready_render", () => {
    const { result, rerender } = renderHook(({ ready }) => useRevealedOnce(ready), {
      initialProps: { ready: false },
    });
    expect(result.current).toBe(false);
    rerender({ ready: true });
    expect(result.current).toBe(true);
    rerender({ ready: false });
    expect(result.current).toBe(true);
  });

  it("revealed_once_ready_at_once_is_true", () => {
    const { result } = renderHook(() => useRevealedOnce(true));
    expect(result.current).toBe(true);
  });
});
