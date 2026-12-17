// Strict lint for ui/ (ADR-0014, ADR-0064): typescript-eslint strict type-checked, React hooks,
// jsx-a11y strict, Next.js rules, Storybook rules and the three-layer import boundaries.
import eslintJs from "@eslint/js";
import nextPlugin from "@next/eslint-plugin-next";
import prettierConfig from "eslint-config-prettier";
import jsxA11y from "eslint-plugin-jsx-a11y";
import reactHooks from "eslint-plugin-react-hooks";
import storybook from "eslint-plugin-storybook";
import globals from "globals";
import tseslint from "typescript-eslint";

const shortNamesAllowed = ["id", "io", "ui", "db", "os", "ok"];

/** Layers import only downward: app -> components -> design-system (ADR-0014). */
function layerBoundary(files, forbiddenLayers) {
  return {
    files,
    rules: {
      "no-restricted-imports": [
        "error",
        {
          patterns: forbiddenLayers.map((layer) => ({
            group: [`@/${layer}`, `@/${layer}/*`, `**/${layer}/*`],
            message: `This layer may not import from src/${layer} (ADR-0014 layers import only downward).`,
          })),
        },
      ],
    },
  };
}

export default tseslint.config(
  {
    ignores: [
      ".next/**",
      "out/**",
      "coverage/**",
      "storybook-static/**",
      "playwright-report/**",
      "test-results/**",
      "next-env.d.ts",
    ],
  },
  eslintJs.configs.recommended,
  ...tseslint.configs.strictTypeChecked,
  ...tseslint.configs.stylisticTypeChecked,
  {
    languageOptions: {
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
      globals: { ...globals.browser, ...globals.node },
    },
  },
  jsxA11y.flatConfigs.strict,
  reactHooks.configs.flat["recommended-latest"],
  nextPlugin.configs["core-web-vitals"],
  ...storybook.configs["flat/recommended"],
  {
    rules: {
      "@typescript-eslint/no-explicit-any": "error",
      "@typescript-eslint/consistent-type-imports": "error",
      "@typescript-eslint/restrict-template-expressions": ["error", { allowNumber: true }],
      "id-length": ["error", { min: 3, exceptions: shortNamesAllowed, properties: "never" }],
      "no-restricted-syntax": [
        "error",
        {
          selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
          message: "Never render HTML from strings: target content is untrusted (ADR-0029).",
        },
        {
          selector: "MemberExpression[property.name=/^(innerHTML|outerHTML)$/]",
          message: "Never write HTML from strings: target content is untrusted (ADR-0029).",
        },
      ],
      "no-console": "error",
      // A scrollable region must be focusable for keyboard users (axe scrollable-region-focusable).
      "jsx-a11y/no-noninteractive-tabindex": ["error", { tags: [], roles: ["tabpanel", "region"] }],
      eqeqeq: "error",
    },
  },
  layerBoundary(["src/design-system/**"], ["components", "app", "data"]),
  layerBoundary(["src/components/**"], ["app"]),
  layerBoundary(["src/data/**"], ["components", "app", "design-system"]),
  {
    files: ["**/*.test.{ts,tsx}", "src/test-support/**", "e2e/**"],
    rules: {
      "@typescript-eslint/no-non-null-assertion": "off",
      "@typescript-eslint/unbound-method": "off",
      "@typescript-eslint/no-empty-function": "off",
    },
  },
  {
    // Build and test scripts report on the console.
    files: ["scripts/**"],
    rules: { "no-console": "off" },
  },
  {
    files: ["**/*.mjs", "**/*.js"],
    ...tseslint.configs.disableTypeChecked,
  },
  prettierConfig,
);
