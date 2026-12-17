"use client";

import { useState } from "react";

import { Button } from "@/design-system/button/Button";

/** Props of {@link CopyButton}. */
export interface CopyButtonProps {
  /** The text put on the clipboard. Luigi's own text only, never target content. */
  text: string;
  /** What is copied, for screen readers, such as "plan hash". */
  what: string;
}

/**
 * Copies Luigi's own text (a plan hash, a command, a canary value) to the clipboard and says so
 * in a polite live region. When the browser refuses, it asks the person to select the text.
 */
export function CopyButton({ text, what }: CopyButtonProps) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const copy = () => {
    const clipboard = globalThis.navigator.clipboard as Clipboard | undefined;
    if (clipboard === undefined) {
      setState("failed");
      return;
    }
    clipboard.writeText(text).then(
      () => {
        setState("copied");
      },
      () => {
        setState("failed");
      },
    );
  };
  return (
    <span className="inline-flex items-center gap-sm">
      <Button variant="ghost" icon="content_copy" onClick={copy} aria-label={`Copy ${what}`}>
        Copy
      </Button>
      <span role="status" className="text-label-sm text-on-surface-variant">
        {state === "copied" && "Copied"}
        {state === "failed" && "Copy failed: select the text instead"}
      </span>
    </span>
  );
}
