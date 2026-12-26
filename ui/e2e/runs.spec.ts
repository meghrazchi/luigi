import { expect, test } from "@playwright/test";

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
import { collectPageErrors, expectNoAxeViolations, fakeApi, storeApiToken } from "./support";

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

test.describe("runs pages with a mocked API", () => {
  let errors: string[] = [];

  test.beforeEach(async ({ page }) => {
    errors = collectPageErrors(page);
    await storeApiToken(page);
    await fakeApi(page, ({ method, path }) =>
      path.endsWith("/summary") ? runSummary() : answers[`${method} ${path}`],
    );
  });

  test.afterEach(() => {
    expect(errors).toStrictEqual([]);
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

  test("new_run_plans_and_shows_the_local_model", async ({ page }) => {
    const plannedModels: unknown[] = [];
    await page.route("**/api/v1/runs/plan", async (route) => {
      const body = route.request().postDataJSON() as { model: "mock" | "local" };
      plannedModels.push(body.model);
      await route.fulfill({
        json: {
          ...plannedRun,
          model: body.model,
          ...(body.model === "local"
            ? { parallel_attempts: 2, sandbox_backend: "firecracker" }
            : {}),
        },
      });
    });
    await page.goto("/runs/new/");
    const model = page.getByRole("group", { name: "Model" });
    await expect(model.getByRole("button", { name: "Mock" })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    await expect(page.getByText(/model Mock\./)).toBeVisible();
    await model.getByRole("button", { name: "Local" }).click();
    await expect(page.getByText(/Firecracker — microVM isolation, model Local\./)).toBeVisible();
    await expect(page.getByRole("complementary", { name: "Plan summary" })).toContainText("Local");
    expect(plannedModels).toContain("local");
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
