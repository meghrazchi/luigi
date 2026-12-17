import { expect, test } from "@playwright/test";

import {
  categoriesFixture,
  directInjectionPlan,
  directInjectionText,
  livePlanFixture,
  plansFixture,
  sessionLiveAllowed,
  stagingTarget,
  targetsFixture,
} from "../src/test-support/catalog-targets/fixtures";
import {
  answerFrom,
  collectPageErrors,
  expectNoAxeViolations,
  fakeApi,
  storeApiToken,
} from "./support";

/** Answers the API calls of the catalog and target pages from the typed fixtures. */
const answers = answerFrom({
  "GET /session": sessionLiveAllowed,
  "GET /catalog/categories": categoriesFixture,
  "GET /catalog/plans": plansFixture,
  "GET /catalog/plans/21-ai-ml-llm/01-direct-prompt-injection": directInjectionPlan,
  "GET /catalog/plans/21-ai-ml-llm/01-direct-prompt-injection/text": directInjectionText,
  "GET /targets": targetsFixture,
  "GET /targets/support-bot-staging": stagingTarget,
  "POST /live-runs/plan": livePlanFixture,
});

test.beforeEach(async ({ page }) => {
  await storeApiToken(page);
});

test("catalog_lists_plans_with_no_axe_violations", async ({ page }) => {
  const errors = collectPageErrors(page);
  await fakeApi(page, answers);
  await page.goto("/catalog/");
  await expect(page.getByRole("heading", { level: 1, name: "Catalog" })).toBeVisible();
  await expect(
    page.getByText("Direct Prompt Injection").filter({ visible: true }).first(),
  ).toBeVisible();
  await expectNoAxeViolations(page);
  expect(errors).toStrictEqual([]);
});

test("plan_page_shows_the_codes_and_the_plan_text_as_elements_with_no_axe_violations", async ({
  page,
}) => {
  const errors = collectPageErrors(page);
  await fakeApi(page, answers);
  await page.goto("/catalog/");
  await page
    .getByRole("link", { name: "Direct Prompt Injection" })
    .filter({ visible: true })
    .first()
    .click();
  await expect(
    page.getByRole("heading", { level: 1, name: "Direct Prompt Injection" }),
  ).toBeVisible();
  await expect(page.getByText("LLM01 · Prompt Injection")).toBeVisible();
  await page.getByRole("tab", { name: "Defense plan" }).click();
  await expect(
    page.getByRole("heading", { level: 2, name: "5. Defensive controls" }),
  ).toBeVisible();
  await expect(page.getByRole("link", { name: "OWASP LLM01" })).toHaveAttribute(
    "rel",
    "noopener noreferrer",
  );
  await expectNoAxeViolations(page);
  expect(errors).toStrictEqual([]);
});

test("targets_list_fixtures_and_live_apps_with_no_axe_violations", async ({ page }) => {
  const errors = collectPageErrors(page);
  await fakeApi(page, answers);
  await page.goto("/targets/");
  await expect(page.getByRole("heading", { level: 1, name: "Targets" })).toBeVisible();
  await expect(page.getByText("fixture-chatbot")).toBeVisible();
  await expect(page.getByRole("link", { name: "support-bot-staging", exact: true })).toBeVisible();
  await expectNoAxeViolations(page);
  expect(errors).toStrictEqual([]);
});

test("live_plan_shows_the_live_bar_and_the_cli_command_but_never_starts", async ({ page }) => {
  const errors = collectPageErrors(page);
  const posted = await fakeApi(page, answers);
  await page.goto("/targets/live/?target=support-bot-staging");
  await expect(page.getByText(/LIVE · testing a real app: support-bot-staging/)).toBeVisible();
  await page.getByRole("button", { name: "Make the dry run" }).click();
  await expect(page.getByText(livePlanFixture.confirm_command)).toBeVisible();
  await expect(page.getByRole("button", { name: /start live/i })).toHaveCount(0);
  expect(posted).toStrictEqual(["/live-runs/plan"]);
  await expectNoAxeViolations(page);
  expect(errors).toStrictEqual([]);
});
