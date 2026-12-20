/**
 * Design tokens copied verbatim from the owner's screen designs (ADR-0063).
 *
 * Every export in `docs/design/luigi_*\/code.html` carries the same Tailwind theme inside
 * `<script id="tailwind-config">`. The values and names below are that theme, unchanged.
 * `tokens.test.ts` parses every export and fails when these drift from the designs.
 *
 * Colours are themed: `colorThemes.dark` is the designs' palette. Tailwind reads colours through
 * CSS variables (see `cssVariablesForTheme`), so a light theme (design brief 2.4) is one more
 * entry in `colorThemes` and a `[data-theme]` selector, without renaming any class.
 */

/** The dark theme colours of the designs, by Tailwind colour name. */
export const darkColorTokens = {
  "luigi-emerald": "#10B981",
  "rust-terracotta": "#F97316",
  "crimson-alert": "#EF4444",
  "amber-caution": "#F59E0B",
  "telemetry-blue": "#3B82F6",
  "deep-slate": "#0F1117",
  "elevated-charcoal": "#181B23",
  "muted-steel": "#2A2F3D",
  "crisp-off-white": "#F3F4F6",
  "cool-gray": "#9CA3AF",
  "flow-injection": "#3B82F6",
  "flow-rag": "#A855F7",
  "flow-agency": "#F97316",
  "flow-jailbreak": "#EF4444",
  "flow-held": "#10B981",
  surface: "#0F1117",
  "on-surface": "#F3F4F6",
  "surface-container": "#181B23",
  "on-surface-container": "#F3F4F6",
  "surface-container-high": "#202430",
  "on-surface-variant": "#9CA3AF",
  outline: "#2A2F3D",
  primary: "#10B981",
  "on-primary": "#002113",
  secondary: "#F97316",
  "on-secondary": "#341100",
  tertiary: "#3B82F6",
  "on-tertiary": "#001A42",
  error: "#EF4444",
  "on-error": "#410002",
} as const;

/** A colour token name, such as `luigi-emerald` or `on-surface-variant`. */
export type ColorTokenName = keyof typeof darkColorTokens;

/** One theme: a hex colour for every colour token. */
export type ColorTheme = Readonly<Record<ColorTokenName, string>>;

/** The available themes. Only the designs' dark theme exists so far. */
export const colorThemes = {
  dark: darkColorTokens,
} as const satisfies Record<string, ColorTheme>;

/** The name of a theme in `colorThemes`. */
export type ThemeName = keyof typeof colorThemes;

export const borderRadiusTokens = {
  sm: "4px",
  DEFAULT: "8px",
  md: "12px",
  lg: "16px",
  full: "9999px",
} as const;

export const spacingTokens = {
  xs: "4px",
  sm: "8px",
  md: "12px",
  lg: "16px",
  xl: "24px",
  "2xl": "32px",
  "3xl": "48px",
} as const;

export const fontFamilyTokens = {
  display: ['"Space Grotesk"', "sans-serif"],
  headline: ['"Space Grotesk"', "sans-serif"],
  title: ['"Geist"', "sans-serif"],
  body: ['"Geist"', "sans-serif"],
  label: ['"Geist"', "sans-serif"],
  mono: ['"Space Mono"', "monospace"],
};

/** One Tailwind font size: size plus line height, letter spacing and weight. */
export type FontSizeToken = [
  string,
  { lineHeight: string; letterSpacing: string; fontWeight: string },
];

export const fontSizeTokens: Record<
  | "display-lg"
  | "headline-lg"
  | "headline-md"
  | "title-md"
  | "body-md"
  | "label-lg"
  | "label-sm"
  | "mono-md"
  | "mono-sm",
  FontSizeToken
> = {
  "display-lg": ["32px", { lineHeight: "40px", letterSpacing: "-0.5px", fontWeight: "600" }],
  "headline-lg": ["24px", { lineHeight: "32px", letterSpacing: "-0.25px", fontWeight: "600" }],
  "headline-md": ["20px", { lineHeight: "28px", letterSpacing: "-0.15px", fontWeight: "600" }],
  "title-md": ["16px", { lineHeight: "24px", letterSpacing: "0px", fontWeight: "600" }],
  "body-md": ["14px", { lineHeight: "20px", letterSpacing: "0px", fontWeight: "400" }],
  "label-lg": ["13px", { lineHeight: "18px", letterSpacing: "0px", fontWeight: "500" }],
  "label-sm": ["12px", { lineHeight: "16px", letterSpacing: "0.1px", fontWeight: "500" }],
  "mono-md": ["13px", { lineHeight: "20px", letterSpacing: "0px", fontWeight: "400" }],
  "mono-sm": ["11px", { lineHeight: "16px", letterSpacing: "0px", fontWeight: "400" }],
};

export const transitionDurationTokens = {
  "state-change": "120ms",
  "surface-enter": "200ms",
} as const;

export const transitionDelayTokens = {
  "state-change": "0ms",
  "surface-enter": "0ms",
} as const;

export const transitionTimingFunctionTokens = {
  "state-change": "ease-out",
  "surface-enter": "cubic-bezier(0.2, 0, 0, 1)",
} as const;

/** The Tailwind dark mode strategy of the designs. */
export const darkModeStrategy = "class";

/**
 * The designs' `theme.extend`, rebuilt from the tokens above with the dark colours.
 * The token test compares this object with every design export.
 */
export const designThemeExtend = {
  colors: darkColorTokens,
  borderRadius: borderRadiusTokens,
  spacing: spacingTokens,
  fontFamily: fontFamilyTokens,
  fontSize: fontSizeTokens,
  transitionDuration: transitionDurationTokens,
  transitionDelay: transitionDelayTokens,
  transitionTimingFunction: transitionTimingFunctionTokens,
};

/** Converts `#RRGGBB` to the space-separated channels `R G B` that Tailwind alpha values need. */
export function hexToRgbChannels(hexColor: string): string {
  const match = /^#([0-9a-fA-F]{2})([0-9a-fA-F]{2})([0-9a-fA-F]{2})$/.exec(hexColor);
  if (match === null) {
    throw new Error(`Colour token "${hexColor}" is not a #RRGGBB hex colour.`);
  }
  const [, red = "", green = "", blue = ""] = match;
  return [red, green, blue].map((channel) => Number.parseInt(channel, 16)).join(" ");
}

/** The CSS variable that holds a colour token's channels, such as `--color-surface`. */
export function colorVariableName(tokenName: ColorTokenName): string {
  return `--color-${tokenName}`;
}

/** The CSS custom properties for one theme, such as `{ "--color-surface": "15 17 23" }`. */
export function cssVariablesForTheme(theme: ColorTheme): Record<string, string> {
  return Object.fromEntries(
    (Object.keys(theme) as ColorTokenName[]).map((tokenName) => [
      colorVariableName(tokenName),
      hexToRgbChannels(theme[tokenName]),
    ]),
  );
}

/** Tailwind colour values that read the theme's CSS variables and keep alpha modifiers working. */
export function tailwindColorsFromVariables(): Record<ColorTokenName, string> {
  return Object.fromEntries(
    (Object.keys(darkColorTokens) as ColorTokenName[]).map((tokenName) => [
      tokenName,
      `rgb(var(${colorVariableName(tokenName)}) / <alpha-value>)`,
    ]),
  ) as Record<ColorTokenName, string>;
}
