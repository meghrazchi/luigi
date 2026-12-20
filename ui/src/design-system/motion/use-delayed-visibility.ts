"use client";

import { useEffect, useState } from "react";

/**
 * Returns `false` until `delayMs` has passed, then `true`. Loading states use it to show nothing
 * for the first 300 ms (design brief 2.8), so fast responses never flash a skeleton.
 */
export function useDelayedVisibility(delayMs: number): boolean {
  const [visible, setVisible] = useState(delayMs <= 0);
  useEffect(() => {
    if (delayMs <= 0) {
      return undefined;
    }
    const timer = setTimeout(() => {
      setVisible(true);
    }, delayMs);
    return () => {
      clearTimeout(timer);
    };
  }, [delayMs]);
  return visible;
}
