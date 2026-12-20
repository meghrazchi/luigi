import "@testing-library/jest-dom/vitest";

import { cleanup } from "@testing-library/react";

// jsdom lacks these browser APIs; Radix UI, TanStack Virtual and the chart wrapper use them.
// Tests in the node environment (such as the token test) have no DOM to patch.
if (typeof window !== "undefined") {
  class ResizeObserverStub implements ResizeObserver {
    observe(): void {}
    unobserve(): void {}
    disconnect(): void {}
  }
  globalThis.ResizeObserver = ResizeObserverStub;

  Element.prototype.hasPointerCapture = () => false;
  Element.prototype.releasePointerCapture = () => undefined;
  Element.prototype.scrollIntoView = () => undefined;

  if (typeof window.matchMedia !== "function") {
    window.matchMedia = (query: string): MediaQueryList =>
      ({
        matches: false,
        media: query,
        onchange: null,
        addEventListener: () => undefined,
        removeEventListener: () => undefined,
        dispatchEvent: () => false,
      }) as unknown as MediaQueryList;
  }
}

afterEach(() => {
  cleanup();
  // The API token lives in session storage (ADR-0065); no test may see another test's token.
  if (typeof window !== "undefined") {
    window.sessionStorage.clear();
  }
});
