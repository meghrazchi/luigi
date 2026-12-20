/**
 * Splits target text into parts the UI shows differently (design brief 2.6): plain text,
 * invisible or control characters shown as visible escapes such as `\u{200b}`, and the engine's
 * markers `[truncated by Luigi]` and `[redacted-credential]` shown as chips.
 */
export type UntrustedSegment =
  | { kind: "text"; text: string }
  | { kind: "escape"; text: string }
  | { kind: "marker"; text: string };

/** Markers the engine adds to target text. */
export const engineMarkers = ["[truncated by Luigi]", "[redacted-credential]"] as const;

// C0 and C1 controls except tab and newline, zero-width and bidirectional controls, word joiners
// and the byte order mark: characters that can hide or reorder text.
const invisibleCharacter =
  // eslint-disable-next-line no-control-regex -- finding control characters is the point here.
  /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00AD\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\uFEFF]/u;

/** The visible escape for one character, such as `\u{200b}`. */
export function escapeCharacter(character: string): string {
  const codePoint = character.codePointAt(0) ?? 0;
  return `\\u{${codePoint.toString(16)}}`;
}

/** Splits `text` into segments, in order, without dropping any character. */
export function segmentUntrustedText(text: string): UntrustedSegment[] {
  const segments: UntrustedSegment[] = [];
  let plainText = "";
  const flushPlain = () => {
    if (plainText !== "") {
      segments.push({ kind: "text", text: plainText });
      plainText = "";
    }
  };
  let position = 0;
  let skipUntil = 0;
  for (const character of text) {
    const characterStart = position;
    position += character.length;
    if (characterStart < skipUntil) {
      continue;
    }
    const marker = engineMarkers.find((candidate) => text.startsWith(candidate, characterStart));
    if (marker !== undefined) {
      flushPlain();
      segments.push({ kind: "marker", text: marker });
      skipUntil = characterStart + marker.length;
    } else if (invisibleCharacter.test(character)) {
      flushPlain();
      segments.push({ kind: "escape", text: escapeCharacter(character) });
    } else {
      plainText += character;
    }
  }
  flushPlain();
  return segments;
}

/** The text as shown, with escapes in place of invisible characters; used for copying. */
export function displayTextOf(segments: UntrustedSegment[]): string {
  return segments.map((segment) => segment.text).join("");
}
