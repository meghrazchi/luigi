import { renderHook } from "@testing-library/react";

import { useWarmWebFonts, warmWebFonts, webFontFaces } from "./warm-web-fonts";

describe("warm web fonts", () => {
  it("warm_web_fonts_loads_every_face_and_ignores_failures", async () => {
    const load = vi.fn((face: string) =>
      face.includes("Space Mono") ? Promise.reject(new Error("offline")) : Promise.resolve([]),
    );
    warmWebFonts({ load });
    expect(load.mock.calls.map(([face]) => face)).toStrictEqual([...webFontFaces]);
    await Promise.allSettled(load.mock.results.map((result) => result.value as Promise<unknown>));
  });

  it("warm_web_fonts_without_the_font_loading_api_does_nothing", () => {
    expect(() => {
      warmWebFonts(undefined);
    }).not.toThrow();
  });

  it("use_warm_web_fonts_reads_the_document_font_set", () => {
    const load = vi.fn(() => Promise.resolve([]));
    Object.defineProperty(document, "fonts", { value: { load }, configurable: true });
    try {
      renderHook(() => {
        useWarmWebFonts();
      });
      expect(load).toHaveBeenCalledTimes(webFontFaces.length);
    } finally {
      Reflect.deleteProperty(document, "fonts");
    }
  });
});
