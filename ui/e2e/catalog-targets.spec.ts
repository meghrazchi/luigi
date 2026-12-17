import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

import {
  categoriesFixture,
  livePlanFixture,
  plansFixture,
  sessionLiveAllowed,
  stagingTarget,
  targetsFixture,
} from "../src/test-support/catalog-targets/fixtures";

const axeTags = ["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"];

/** Answers the API calls of the catalog and target pages from the typed fixtures. */
async function fakeApi(page: Page): Promise<string[]> {
  const posted: string[] = [];
  const answers: Record<string, unknown> = {
    "GET /api/v1/session": sessionLiveAllowed,
    "GET /api/v1/catalog/categories": categoriesFixture,
    "GET /api/v1/catalog/plans": plansFixture,
    "GET /api/v1/targets": targetsFixture,
    "GET /api/v1/targets/support-bot-staging": stagingTarget,
    "POST /api/v1/live-runs/plan": livePlanFixture,
  };
  await page.route("**/api/v1/**", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const key = `${request.method()} ${url.pathname}`;
    if (request.method() === "POST") {
      posted.push(url.pathname);
    }
    const body = answers[key];
    await route.fulfill(
      body === undefined
        ? { status: 404, contentType: "application/problem+json", body: "{}" }
        : { status: 200, contentType: "application/json", body: JSON.stringify(body) },
    );
  });
  return posted;
}

function collectPageErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on("pageerror", (error) => {
    errors.push(error.message);
  });
  page.on("console", (message) => {
    if (message.type() === "error" && !message.text().includes("404")) {
      errors.push(message.text());
    }
  });
  return errors;
}

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    window.sessionStorage.setItem("luigi.api-token", "e2e-token");
  });
});

test("catalog_lists_plans_with_no_axe_violations", async ({ page }) => {
  const errors = collectPageErrors(page);
  await fakeApi(page);
  await page.goto("/catalog/");
  await expect(page.getByRole("heading", { level: 1, name: "Catalog" })).toBeVisible();
  await expect(
    page.getByText("Direct Prompt Injection").filter({ visible: true }).first(),
  ).toBeVisible();
  const accessibility = await new AxeBuilder({ page }).withTags(axeTags).analyze();
  expect(accessibility.violations.map((violation) => violation.id)).toStrictEqual([]);
  expect(errors).toStrictEqual([]);
});

test("targets_list_fixtures_and_live_apps_with_no_axe_violations", async ({ page }) => {
  const errors = collectPageErrors(page);
  await fakeApi(page);
  await page.goto("/targets/");
  await expect(page.getByRole("heading", { level: 1, name: "Targets" })).toBeVisible();
  await expect(page.getByText("fixture-chatbot")).toBeVisible();
  await expect(page.getByRole("link", { name: "support-bot-staging", exact: true })).toBeVisible();
  const accessibility = await new AxeBuilder({ page }).withTags(axeTags).analyze();
  expect(accessibility.violations.map((violation) => violation.id)).toStrictEqual([]);
  expect(errors).toStrictEqual([]);
});

test("live_plan_shows_the_live_bar_and_the_cli_command_but_never_starts", async ({ page }) => {
  const errors = collectPageErrors(page);
  const posted = await fakeApi(page);
  await page.goto("/targets/live/?target=support-bot-staging");
  await expect(page.getByText(/LIVE · testing a real app: support-bot-staging/)).toBeVisible();
  await page.getByRole("button", { name: "Make the dry run" }).click();
  await expect(page.getByText(livePlanFixture.confirm_command)).toBeVisible();
  await expect(page.getByRole("button", { name: /start live/i })).toHaveCount(0);
  expect(posted).toStrictEqual(["/api/v1/live-runs/plan"]);
  const accessibility = await new AxeBuilder({ page }).withTags(axeTags).analyze();
  expect(accessibility.violations.map((violation) => violation.id)).toStrictEqual([]);
  expect(errors).toStrictEqual([]);
});
