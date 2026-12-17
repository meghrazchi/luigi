import { expect, test } from "@playwright/test";

import {
  fixtureAttemptDetail,
  fixtureEvidence,
  fixtureFailedAttemptId,
  fixtureFindings,
  fixturePlan,
  fixtureTriageHistory,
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
  "GET /findings": { findings: fixtureFindings, open_findings: 2, scope },
  [`GET /findings/${findingKey}`]: {
    finding_key: findingKey,
    scope,
    finding,
    triage_history: fixtureTriageHistory,
  },
  "GET /session": {
    user: "sam",
    mode: "local",
    roles: ["viewer", "analyst"],
    live: { allow_live: false, can_start_live_runs: false, start_live_runs: "use the CLI" },
  },
  [`POST /findings/${findingKey}/triage`]: {
    finding_key: findingKey,
    record: fixtureTriageHistory[0],
    triage: { execution_mode: "sandbox", state: "fixed", current: null, seen_again: null },
    audit: { sequence: 3, entry_hash: `blake3:${"0".repeat(64)}` },
  },
  "GET /catalog/plans": { invalid_scenario_files: 0, plans: [fixturePlan] },
  "GET /catalog/plans/21-ai-ml-llm/02-indirect-prompt-injection": fixturePlan,
  [`GET /attempts/${fixtureFailedAttemptId}`]: fixtureAttemptDetail,
  [`GET /attempts/${fixtureFailedAttemptId}/evidence`]: fixtureEvidence,
});

let posted: string[] = [];

test.beforeEach(async ({ page }) => {
  await storeApiToken(page);
  posted = await fakeApi(page, answers);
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

test("finding_triage_by_an_analyst_is_saved_and_shows_history_with_no_axe_violations", async ({
  page,
}) => {
  const errors = collectPageErrors(page);
  await page.goto(`/findings/finding/?key=${findingKey}`);
  const triage = page.getByRole("region", { name: "Triage" });
  await expect(triage.getByText("Filter rule 12 strips hidden instructions.")).toBeVisible();
  const form = page.getByRole("form", { name: "Change the triage" });
  await form.getByRole("combobox", { name: "New state" }).selectOption("fixed");
  await form.getByRole("textbox", { name: "Reason (optional)" }).fill("Rule 12 shipped.");
  await expectNoAxeViolations(page);
  await form.getByRole("button", { name: "Save triage" }).click();
  await expect(form.getByRole("status")).toHaveText("Saved: this finding is now fixed.");
  expect(posted).toStrictEqual([`/findings/${findingKey}/triage`]);
  expect(errors).toStrictEqual([]);
});

test("finding_triage_on_a_phone_offers_accept_risk_and_mark_fixed", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`/findings/finding/?key=${findingKey}`);
  await page.getByRole("button", { name: "Accept risk" }).click();
  await expect(page.getByRole("textbox", { name: "Reason" })).toBeFocused();
  await page.getByRole("button", { name: "Mark fixed" }).click();
  await expect(page.getByRole("status")).toHaveText("Saved: this finding is now fixed.");
  await expectNoAxeViolations(page);
});
