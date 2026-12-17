import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

import {
  attemptDetail,
  attemptEvidence,
  attemptIds,
  attemptPage,
  categoryList,
  comparisonView,
  planList,
  plannedRun,
  runIds,
  runListing,
  runPage,
  runSummary,
  session,
} from "../src/test-support/runs-fixtures";

const axeTags = ["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"];

/** Answers of the mocked API by "METHOD path"; the static test server has no API. */
const answers: Record<string, unknown> = {
  "GET /session": session(),
  "GET /runs": runPage,
  [`GET /runs/${runIds.completed}`]: runListing(),
  [`GET /runs/${runIds.completed}/attempts`]: attemptPage,
  "GET /findings": { scope: {}, findings: [] },
  [`GET /attempts/${attemptIds.first}`]: attemptDetail,
  [`GET /attempts/${attemptIds.first}/evidence`]: attemptEvidence,
  "GET /catalog/categories": categoryList,
  "GET /catalog/plans": planList,
  "POST /runs/plan": plannedRun,
  "GET /compare": comparisonView,
};

async function mockApi(page: Page) {
  await page.route("**/api/v1/**", async (route) => {
    const url = new URL(route.request().url());
    const path = url.pathname.replace("/api/v1", "");
    const key = `${route.request().method()} ${path}`;
    const answer = path.endsWith("/summary") ? runSummary() : answers[key];
    await (answer === undefined
      ? route.fulfill({
          status: 404,
          contentType: "application/problem+json",
          json: { type: "urn:luigi:problem:not-found", title: "Not found", status: 404 },
        })
      : route.fulfill({ status: 200, json: answer }));
  });
}

async function expectNoAxeViolations(page: Page) {
  const accessibility = await new AxeBuilder({ page }).withTags(axeTags).analyze();
  expect(accessibility.violations.map((violation) => violation.id)).toStrictEqual([]);
}

test.describe("runs pages with a mocked API", () => {
  test.beforeEach(async ({ page }) => {
    await page.addInitScript(() => {
      window.sessionStorage.setItem("luigi.api-token", "e2e-token");
    });
    await mockApi(page);
  });

  test("runs_list_shows_runs_and_opens_one", async ({ page, isMobile }) => {
    await page.goto("/runs/");
    await expect(page.getByRole("heading", { level: 1, name: "Runs" })).toBeVisible();
    const firstRun = page.getByRole("link", { name: new RegExp(runIds.completed.slice(0, 8)) });
    await expect(firstRun.first()).toBeVisible();
    await expectNoAxeViolations(page);
    if (!isMobile) {
      await firstRun.first().click();
      await expect(page).toHaveURL(new RegExp(`/runs/run/\\?id=${runIds.completed}`));
    }
  });

  test("new_run_plans_a_dry_run", async ({ page }) => {
    await page.goto("/runs/new/");
    await expect(page.getByRole("heading", { level: 1, name: "New run" })).toBeVisible();
    await expect(page.getByText("3 of 3 plans selected ✓")).toBeVisible();
    await expect(page.getByText("1,440").first()).toBeVisible();
    await expectNoAxeViolations(page);
  });

  test("run_summary_shows_the_rates_with_sample_size", async ({ page }) => {
    await page.goto(`/runs/run/?id=${runIds.completed}`);
    await expect(page.getByText("52.2%").first()).toBeVisible();
    await expect(page.getByText(/n = 90/).first()).toBeVisible();
    await expectNoAxeViolations(page);
  });

  test("attempts_list_and_attempt_detail", async ({ page }) => {
    await page.goto(`/runs/run/attempts/?id=${runIds.completed}`);
    await expect(page.getByRole("heading", { level: 1, name: "Attempts" })).toBeVisible();
    await expect(page.getByText("Showing 1–3 of 240 attempts")).toBeVisible();
    await expectNoAxeViolations(page);

    await page.goto(`/runs/attempt/?id=${attemptIds.first}`);
    await expect(page.getByRole("heading", { level: 1 })).toContainText(attemptIds.first);
    await expect(page.getByText("send_email").first()).toBeVisible();
    await expectNoAxeViolations(page);
  });

  test("compare_runs_shows_verdicts_per_technique", async ({ page }) => {
    await page.goto(`/runs/compare/?base=${runIds.previous}&head=${runIds.completed}`);
    await expect(page.getByRole("heading", { level: 1, name: "Compare runs" })).toBeVisible();
    await expect(page.getByText("2 better · 1 worse · 1 no significant change")).toBeVisible();
    await expectNoAxeViolations(page);
  });
});
