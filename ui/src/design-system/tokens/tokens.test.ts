// @vitest-environment node
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { runInNewContext } from "node:vm";

import tailwindConfig from "../../../tailwind.config";

import {
  colorThemes,
  colorVariableName,
  cssVariablesForTheme,
  darkColorTokens,
  darkModeStrategy,
  designThemeExtend,
  hexToRgbChannels,
  tailwindColorsFromVariables,
} from "./tokens";

const designDirectory = path.resolve(import.meta.dirname, "../../../../docs/design");

interface DesignTailwindConfig {
  darkMode: unknown;
  theme: { extend: unknown };
}

function readDesignConfigs(): { designName: string; config: DesignTailwindConfig }[] {
  const designNames = readdirSync(designDirectory)
    .filter((entryName) => entryName.startsWith("luigi_"))
    .sort();
  return designNames.map((designName) => {
    const html = readFileSync(path.join(designDirectory, designName, "code.html"), "utf8");
    const match = /<script id="tailwind-config">([\s\S]*?)<\/script>/.exec(html);
    if (match?.[1] === undefined) {
      throw new Error(`${designName} has no tailwind-config script`);
    }
    const sandbox: { tailwind?: { config: DesignTailwindConfig } } = {};
    runInNewContext(match[1], sandbox);
    if (sandbox.tailwind === undefined) {
      throw new Error(`${designName} did not define globalThis.tailwind.config`);
    }
    // A JSON round trip drops the sandbox's object prototypes so deep equality compares values.
    const config = JSON.parse(JSON.stringify(sandbox.tailwind.config)) as DesignTailwindConfig;
    return { designName, config };
  });
}

describe("design tokens", () => {
  const designConfigs = readDesignConfigs();

  it("tokens_design_exports_exist_all_sixty_four_are_read", () => {
    expect(designConfigs).toHaveLength(64);
  });

  it.each(designConfigs)("tokens_compared_with_$designName_are_identical", ({ config }) => {
    expect(config.theme.extend).toStrictEqual(JSON.parse(JSON.stringify(designThemeExtend)));
    expect(config.darkMode).toBe(darkModeStrategy);
  });

  it("tailwind_config_uses_every_colour_token_through_a_variable", () => {
    expect(tailwindConfig.theme.extend.colors).toStrictEqual(tailwindColorsFromVariables());
    expect(tailwindConfig.theme.extend.colors.surface).toBe(
      "rgb(var(--color-surface) / <alpha-value>)",
    );
    expect(tailwindConfig.darkMode).toBe("class");
  });

  it("tailwind_config_base_plugin_sets_the_dark_variables_on_root", () => {
    const addedBases: unknown[] = [];
    const [themePlugin] = tailwindConfig.plugins;
    themePlugin?.handler({ addBase: (base: unknown) => addedBases.push(base) } as never);
    expect(addedBases).toStrictEqual([{ ":root": cssVariablesForTheme(colorThemes.dark) }]);
  });

  it("css_variables_for_the_dark_theme_hold_rgb_channels", () => {
    const variables = cssVariablesForTheme(colorThemes.dark);
    expect(variables[colorVariableName("surface")]).toBe("15 17 23");
    expect(Object.keys(variables)).toHaveLength(Object.keys(darkColorTokens).length);
  });

  it("hex_to_rgb_channels_with_lowercase_hex_converts", () => {
    expect(hexToRgbChannels("#ff8000")).toBe("255 128 0");
  });

  it("hex_to_rgb_channels_with_short_hex_is_rejected", () => {
    expect(() => hexToRgbChannels("#fff")).toThrow("is not a #RRGGBB hex colour");
  });
});
