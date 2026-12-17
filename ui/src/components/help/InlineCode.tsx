/** Props of {@link InlineCode}. */
export interface InlineCodeProps {
  /** Static help text where `backticks` mark exact engine names. Never target content. */
  text: string;
}

/** Renders help text with its `backtick` parts in monospace, as plain React text (no HTML). */
export function InlineCode({ text }: InlineCodeProps) {
  return (
    <>
      {text.split("`").map((part, index) =>
        index % 2 === 1 ? (
          // The parts of a static string never move, so their index is a stable key.
          <code key={index} className="font-mono text-mono-sm text-on-surface">
            {part}
          </code>
        ) : (
          part
        ),
      )}
    </>
  );
}
