import { withChartDefaults } from "./chart-accessibility";

describe("withChartDefaults", () => {
  it("chart_defaults_turn_aria_and_decal_on", () => {
    const result = withChartDefaults({ series: [] }, false);
    expect(result.aria).toStrictEqual({ enabled: true, decal: { show: true } });
    expect(result.animation).toBe(true);
  });

  it("chart_defaults_with_reduced_motion_turn_animation_off", () => {
    expect(withChartDefaults({ animation: true }, true).animation).toBe(false);
  });

  it("chart_defaults_keep_the_callers_animation_and_aria_details", () => {
    const result = withChartDefaults(
      {
        animation: false,
        aria: { enabled: false, label: { description: "Custom" }, decal: { show: false } },
      },
      false,
    );
    expect(result.animation).toBe(false);
    expect(result.aria).toStrictEqual({
      enabled: true,
      label: { description: "Custom" },
      decal: { show: false },
    });
  });

  it("chart_defaults_with_an_aria_array_use_its_first_entry", () => {
    const result = withChartDefaults({ aria: [{ label: { enabled: true } }] }, false);
    expect(result.aria).toStrictEqual({
      enabled: true,
      label: { enabled: true },
      decal: { show: true },
    });
  });
});
