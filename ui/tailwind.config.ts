import type { Config } from "tailwindcss";
import plugin from "tailwindcss/plugin";

import {
  borderRadiusTokens,
  colorThemes,
  cssVariablesForTheme,
  darkModeStrategy,
  fontFamilyTokens,
  fontSizeTokens,
  spacingTokens,
  tailwindColorsFromVariables,
  transitionDelayTokens,
  transitionDurationTokens,
  transitionTimingFunctionTokens,
} from "./src/design-system/tokens/tokens";

/**
 * The designs' Tailwind theme (ADR-0063), built from `src/design-system/tokens`.
 * Colours go through CSS variables so a light theme only adds variables (design brief 2.4).
 */
const config = {
  darkMode: darkModeStrategy,
  content: ["./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: tailwindColorsFromVariables(),
      borderRadius: borderRadiusTokens,
      spacing: spacingTokens,
      fontFamily: fontFamilyTokens,
      fontSize: fontSizeTokens,
      transitionDuration: transitionDurationTokens,
      transitionDelay: transitionDelayTokens,
      transitionTimingFunction: transitionTimingFunctionTokens,
    },
  },
  plugins: [
    plugin((pluginApi) => {
      pluginApi.addBase({ ":root": cssVariablesForTheme(colorThemes.dark) });
    }),
  ],
} satisfies Config;

export default config;
