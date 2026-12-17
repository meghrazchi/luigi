"use client";

import { useState } from "react";

/**
 * Returns `false` until `ready` is first `true`, then `true` for good. Pages render the sections
 * below a loading section only once it is ready, so arriving data never pushes visible content
 * down (no layout shift, ADR-0014), and later refetches never hide those sections again.
 */
export function useRevealedOnce(ready: boolean): boolean {
  const [revealed, setRevealed] = useState(ready);
  if (ready && !revealed) {
    setRevealed(true);
  }
  return revealed || ready;
}
