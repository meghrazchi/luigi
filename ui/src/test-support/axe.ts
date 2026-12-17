import axe from "axe-core";

/**
 * Runs axe on a rendered container and fails with the rule IDs when it finds violations
 * (design brief 2.2: 0 violations). Colour contrast needs real layout, so Playwright checks it.
 */
export async function expectNoAxeViolations(container: Element): Promise<void> {
  const results = await axe.run(container, {
    rules: { "color-contrast": { enabled: false }, region: { enabled: false } },
  });
  const summaries = results.violations.map(
    (violation) => `${violation.id}: ${violation.nodes.map((node) => node.html).join(", ")}`,
  );
  expect(summaries).toStrictEqual([]);
}
