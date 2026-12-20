import { useEffect } from "react";

/**
 * Every face that `src/app/fonts.ts` loads, as CSS font shorthands. A browser downloads a face
 * only when text first needs it, so faces used only by data (IDs in Space Mono, bold labels)
 * arrived after the data and moved the page (Lighthouse layout shift on the Overview).
 */
export const webFontFaces = [
  '500 1em "Space Grotesk"',
  '600 1em "Space Grotesk"',
  '700 1em "Space Grotesk"',
  '400 1em "Geist"',
  '500 1em "Geist"',
  '600 1em "Geist"',
  '400 1em "Space Mono"',
  '700 1em "Space Mono"',
] as const;

/** The part of the CSS Font Loading API this module uses. */
export interface FontLoader {
  load: (font: string) => Promise<unknown>;
}

/**
 * Starts downloading every web font face at once, so text is laid out in its final font before
 * the page's data arrives. A face that fails to load keeps the fallback font, as before.
 */
export function warmWebFonts(fonts: FontLoader | undefined): void {
  if (fonts === undefined) {
    return;
  }
  for (const face of webFontFaces) {
    fonts.load(face).catch(() => undefined);
  }
}

/** Warms the web fonts once, after the shell mounts in the browser. */
export function useWarmWebFonts(): void {
  useEffect(() => {
    warmWebFonts((document as { fonts?: FontLoader }).fonts);
  }, []);
}
