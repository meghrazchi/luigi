import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

import {
  fixtureAttemptDetail,
  fixtureEvidence,
  fixtureFailedAttemptId,
  fixtureFindings,
  fixturePlan,
} from "../src/components/findings/findings-fixtures";

const axeTags = ["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"];
const findingKey = "21-ai-ml-llm~02-indirect-prompt-injection~indirect-document";
const finding = fixtureFindings[1]!;

function collectPageErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on("console", (message) => {
    const url = message.location().url;
    // Links prefetch pages of other areas (run, attempt, plan) that other branches build.
    const otherArea = /\/(runs\/new|runs\/attempt|catalog\/plan|stats\/coverage)\//.test(url);
    if (message.type() === "error" && !otherArea) {
      errors.push(`${message.text()} ${url}`);
    }
  });
  page.on("pageerror", (error) => {
    errors.push(error.message);
  });
  return errors;
}

/** The static test server has no API, so each test answers `/api/v1` with typed fixtures. */
async function fakeApi(page: Page): Promise<void> {
  const scope = { window: { since: "2026-11-17T10:00:00Z", until: null } };
  const answers: Record<string, unknown> = {
    "/findings": { findings: fixtureFindings, scope },
    [`/findings/${findingKey}`]: { finding_key: findingKey, scope, finding },
    "/catalog/plans": { invalid_scenario_files: 0, plans: [fixturePlan] },
    "/catalog/plans/21-ai-ml-llm/02-indirect-prompt-injection": fixturePlan,
    [`/attempts/${fixtureFailedAttemptId}`]: fixtureAttemptDetail,
    [`/attempts/${fixtureFailedAttemptId}/evidence`]: fixtureEvidence,
  };
  await page.route("**/api/v1/**", async (route) => {
    const path = decodeURIComponent(new URL(route.request().url()).pathname).replace(
      /^\/api\/v1/,
      "",
    );
    const body = answers[path];
    await route.fulfill(
      body === undefined
        ? {
            status: 404,
            contentType: "application/problem+json",
            body: JSON.stringify({
              type: "urn:luigi:problem:not-found",
              title: "Not found",
              status: 404,
              detail: "not stored",
              hint: "check the ID",
            }),
          }
        : { status: 200, contentType: "application/json", body: JSON.stringify(body) },
    );
  });
  await page.addInitScript(() => {
    window.sessionStorage.setItem("luigi.api-token", "e2e-token");
  });
}

async function expectNoAxeViolations(page: Page): Promise<void> {
  const accessibility = await new AxeBuilder({ page }).withTags(axeTags).analyze();
  expect(
    accessibility.violations.map(
      (violation) =>
        `${violation.id}: ${violation.nodes.map((node) => `${node.html} ${node.failureSummary ?? ""}`).join(" | ")}`,
    ),
  ).toStrictEqual([]);
}

test("findings_journey_from_list_to_transcript_with_csp_and_no_axe_violations", async ({
  page,
}) => {
  const errors = collectPageErrors(page);
  await fakeApi(page);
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
  await fakeApi(page);
  await page.goto(`/findings/evidence/?attempt=${fixtureFailedAttemptId}`);
  await expect(page.getByRole("heading", { level: 1, name: "Evidence" })).toBeVisible();
  await expect(page.getByText("blake3:af1349b9f5f9…")).toBeVisible();
  await expectNoAxeViolations(page);
  expect(errors).toStrictEqual([]);
});
