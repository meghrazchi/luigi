"use client";

import { useSyncExternalStore } from "react";

const reducedMotionQuery = "(prefers-reduced-motion: reduce)";

function subscribe(onChange: () => void): () => void {
  const mediaQuery = window.matchMedia(reducedMotionQuery);
  mediaQuery.addEventListener("change", onChange);
  return () => {
    mediaQuery.removeEventListener("change", onChange);
  };
}

function readSnapshot(): boolean {
  return window.matchMedia(reducedMotionQuery).matches;
}

function readServerSnapshot(): boolean {
  return true;
}

/**
 * `true` when the user asked for reduced motion. Charts then turn animation off and progress
 * stripes stop (design brief 2.2). The static build assumes reduced motion until hydrated.
 */
export function usePrefersReducedMotion(): boolean {
  return useSyncExternalStore(subscribe, readSnapshot, readServerSnapshot);
}
