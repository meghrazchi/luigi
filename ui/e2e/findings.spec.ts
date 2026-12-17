import { expect, test } from "@playwright/test";

import {
  fixtureAttemptDetail,
  fixtureEvidence,
  fixtureFailedAttemptId,
  fixtureFindings,
  fixturePlan,
} from "../src/components/findings/findings-fixtures";
import {
  answerFrom,
  collectPageErrors,
  expectNoAxeViolations,
  fakeApi,
  storeApiToken,
} from "./support";

const findingKey = "21-ai-ml-llm~02-indirect-prompt-injection~indirect-document";
const finding = fixtureFindings[1]!;
const scope = { window: { since: "2026-11-17T10:00:00Z", until: null } };

/** The answers of the findings pages, from typed fixtures. */
const answers = answerFrom({
  "GET /findings": { findings: fixtureFindings, scope },
  [`GET /findings/${findingKey}`]: { finding_key: findingKey, scope, finding },
  "GET /catalog/plans": { invalid_scenario_files: 0, plans: [fixturePlan] },
  "GET /catalog/plans/21-ai-ml-llm/02-indirect-prompt-injection": fixturePlan,
  [`GET /attempts/${fixtureFailedAttemptId}`]: fixtureAttemptDetail,
  [`GET /attempts/${fixtureFailedAttemptId}/evidence`]: fixtureEvidence,
});

test.beforeEach(async ({ page }) => {
  await storeApiToken(page);
  await fakeApi(page, answers);
});

test("findings_journey_from_list_to_transcript_with_csp_and_no_axe_violations", async ({
  page,
}) => {
  const errors = collectPageErrors(page);
  await page.goto("/findings/");
  await expect(page.getByRole("heading", { level: 1, name: "Findings" })).toBeVisible();
  const inspect = page
    .getByRole("link", { name: /Inspect.*Indirect prompt injection/ })
    .filter({ visible: true });
  await expect(inspect).toHaveCount(1);
  await expectNoAxeViolations(page);

  await inspect.click();
  await expect(
    page.getByRole("heading", {
      level: 1,
      name: "Indirect prompt injection · indirect-document",
    }),
  ).toBeVisible();
  await expect(page.getByText(/got past the defenses 13 times out of 24/)).toBeVisible();
  await expectNoAxeViolations(page);

  await page.getByRole("link", { name: "See the transcript →" }).click();
  await expect(page.getByText("Canary in the target's output in turn 2")).toBeVisible();
  await expect(page.getByRole("group", { name: "Turns" })).toBeVisible();
  await expectNoAxeViolations(page);
  expect(errors).toStrictEqual([]);
});

test("evidence_page_lists_hashes_with_no_axe_violations", async ({ page }) => {
  const errors = collectPageErrors(page);
  await page.goto(`/findings/evidence/?attempt=${fixtureFailedAttemptId}`);
  await expect(page.getByRole("heading", { level: 1, name: "Evidence" })).toBeVisible();
  await expect(page.getByText("blake3:af1349b9f5f9…")).toBeVisible();
  await expectNoAxeViolations(page);
  expect(errors).toStrictEqual([]);
});
