/**
 * Number formatting of design brief 2.5: rates as percent with one decimal, counts with locale
 * grouping. `locale` defaults to the browser's locale.
 */

/** Formats a ratio (0 to 1) as a percent with one decimal, such as `52.2%`. */
export function formatPercent(ratio: number, locale?: string): string {
  return new Intl.NumberFormat(locale, {
    style: "percent",
    minimumFractionDigits: 1,
    maximumFractionDigits: 1,
  }).format(ratio);
}

/** Formats a range of ratios as `42.0–62.2%` (an en dash, percent sign once). */
export function formatPercentRange(
  lowerRatio: number,
  upperRatio: number,
  locale?: string,
): string {
  const decimal = new Intl.NumberFormat(locale, {
    minimumFractionDigits: 1,
    maximumFractionDigits: 1,
  });
  return `${decimal.format(lowerRatio * 100)}–${decimal.format(upperRatio * 100)}%`;
}

/** Formats a count with locale grouping, such as `17,280`. */
export function formatCount(count: number, locale?: string): string {
  return new Intl.NumberFormat(locale, { maximumFractionDigits: 0 }).format(count);
}
