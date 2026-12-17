import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

import { collectPageErrors, fakeStatisticsApi } from "./statistics-api";

const axeTags = ["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"];

async function expectNoAxeViolations(page: Page): Promise<void> {
  const accessibility = await new AxeBuilder({ page }).withTags(axeTags).analyze();
  expect(accessibility.violations.map((violation) => violation.id)).toStrictEqual([]);
}

test.describe("statistics pages with an API token", () => {
  test.beforeEach(async ({ page }) => {
    await page.addInitScript(() => {
      window.sessionStorage.setItem("luigi.api-token", "e2e-token");
    });
    await fakeStatisticsApi(page);
  });

  test("overview_shows_rates_with_range_and_n_with_csp_and_no_axe_violations", async ({ page }) => {
    const errors = collectPageErrors(page);
    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1, name: "Overview" })).toBeVisible();
    await expect(page.getByText("95% range 42.0–62.2% · n = 90")).toBeVisible();
    await expect(page.getByText(/Got through 47/)).toBeVisible();
    await expect(page.getByRole("region", { name: "Running now" })).toContainText(
      "support-bot-staging",
    );
    await expect(page.locator("canvas").first()).toBeVisible();
    await expectNoAxeViolations(page);
    expect(errors).toStrictEqual([]);
  });

  test("stats_explorer_slices_by_grouping_with_no_axe_violations", async ({ page }) => {
    const errors = collectPageErrors(page);
    await page.goto("/stats/");
    await expect(page.getByRole("heading", { level: 1, name: "Stats" })).toBeVisible();
    await expect(page.getByRole("region", { name: "Unstable variants" })).toContainText(
      "5 held · 5 got through",
    );
    await page.getByRole("button", { name: "OWASP LLM category" }).click();
    await expect(
      page.getByRole("region", { name: "Attack success by owasp llm category" }),
    ).toBeVisible();
    await expectNoAxeViolations(page);
    expect(errors).toStrictEqual([]);
  });

  test("coverage_and_canary_pages_show_rates_with_n_and_no_axe_violations", async ({ page }) => {
    const errors = collectPageErrors(page);
    await page.goto("/stats/coverage/");
    await expect(page.getByText("2 / 10 OWASP categories tested")).toBeVisible();
    await expectNoAxeViolations(page);
    await page.goto("/stats/canaries/");
    await expect(page.getByText("95% range 0.0–7.4% · n = 48")).toBeVisible();
    await expectNoAxeViolations(page);
    expect(errors).toStrictEqual([]);
  });
});
