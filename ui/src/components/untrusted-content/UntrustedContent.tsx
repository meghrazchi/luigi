"use client";

import { useMemo, useState } from "react";

import { Button } from "@/design-system/button/Button";
import { Chip } from "@/design-system/chip/Chip";
import { Icon } from "@/design-system/icon/Icon";

import { displayTextOf, segmentUntrustedText } from "./untrusted-segments";

/** Props of {@link UntrustedContent}. */
export interface UntrustedContentProps {
  /** Text that came from a tested app. It is rendered as inert text, never as HTML or links. */
  text: string;
  /** What the text is, such as "Model reply" or "Tool call arguments". */
  source?: string;
}

/**
 * The untrusted content block (design brief 2.6, ADR-0029): monospace, a left gutter rule and a
 * label "From the target · untrusted, shown as text". React text nodes only: no HTML, Markdown,
 * links or highlighting. Invisible characters show as escapes and engine markers as chips.
 */
export function UntrustedContent({ text, source }: UntrustedContentProps) {
  const segments = useMemo(() => segmentUntrustedText(text), [text]);
  const [copied, setCopied] = useState(false);

  const copyText = async () => {
    await navigator.clipboard.writeText(displayTextOf(segments));
    setCopied(true);
  };

  return (
    <figure className="flex flex-col gap-xs rounded border border-outline bg-surface-container-high/40">
      <figcaption className="flex flex-wrap items-center justify-between gap-sm px-md pt-sm text-label-sm text-on-surface-variant">
        <span className="flex items-center gap-xs">
          <Icon name="shield" className="text-body-md" />
          {source === undefined ? "" : `${source} · `}From the target · untrusted, shown as text
        </span>
        <span className="flex items-center gap-sm">
          <span aria-live="polite">{copied ? "Copied (untrusted text)" : ""}</span>
          {/* Secondary, not ghost: blue text on the block's tint stays under 4.5:1 on panels. */}
          <Button variant="secondary" icon="content_copy" onClick={() => void copyText()}>
            Copy
          </Button>
        </span>
      </figcaption>
      <pre className="m-sm mt-0 overflow-x-auto whitespace-pre-wrap break-words border-l-2 border-cool-gray/60 px-md py-xs font-mono text-mono-md text-on-surface">
        {segments.map((segment, index) => {
          const key = `${String(index)}-${segment.kind}`;
          if (segment.kind === "text") {
            return <span key={key}>{segment.text}</span>;
          }
          if (segment.kind === "escape") {
            return (
              <span
                key={key}
                title="Invisible character, shown as an escape"
                className="mx-px rounded-sm border border-outline bg-surface px-xs text-mono-sm text-amber-caution"
              >
                {segment.text}
              </span>
            );
          }
          return (
            <Chip key={key} shape="tag" tone="neutral">
              {segment.text}
            </Chip>
          );
        })}
      </pre>
    </figure>
  );
}
