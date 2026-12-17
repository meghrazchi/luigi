import type { ChartOption } from "./chart-option";

/** At most 4 chart updates a second (ADR-0014). */
export const chartUpdateIntervalMs = 250;

/**
 * Adds what every Luigi chart needs to an option: ECharts `aria` on with `decal` patterns so no
 * chart depends on colour alone, no animation under reduced motion, and the designs' text style.
 * Values set in `option` win over the defaults, except that `aria` stays enabled. Colours and
 * axes come from the registered Luigi theme (`chart-theme.ts`).
 */
export function withChartDefaults(option: ChartOption, prefersReducedMotion: boolean): ChartOption {
  const ariaOption = option.aria;
  const callerAria = Array.isArray(ariaOption) ? ariaOption[0] : ariaOption;
  return {
    ...option,
    animation: prefersReducedMotion ? false : (option.animation ?? true),
    aria: { ...callerAria, enabled: true, decal: { show: true, ...callerAria?.decal } },
  };
}
