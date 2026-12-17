import { expect, test, type Locator } from "@playwright/test";

import { fakeAllRoutesApi, topTechniqueId } from "./all-routes-api";
import { collectPageErrors, expectNoAxeViolations, storeApiToken } from "./support";

// The exit of roadmap Phase 6: from the Overview, a user reaches "which technique fails most,
// and show me one transcript" in at most 3 clicks, on desktop and on mobile.

test("overview_reaches_the_top_technique_and_one_of_its_transcripts_in_three_clicks", async ({
  page,
}) => {
  const errors = collectPageErrors(page);
  await storeApiToken(page);
  await fakeAllRoutesApi(page);
  let clicks = 0;
  const click = async (target: Locator) => {
    clicks += 1;
    await target.click();
  };

  await page.goto("/");
  const topTechniques = page.getByRole("region", { name: "Top failing techniques" });
  await expect(topTechniques).toContainText(`Highest: ${topTechniqueId} at 50.0%`);
  const byTechnique = page.getByRole("navigation", { name: "Findings by technique" });
  await expect(byTechnique.getByRole("link").first()).toContainText(topTechniqueId);

  await click(byTechnique.getByRole("link").first());
  await expect(page.getByRole("heading", { level: 1, name: "Findings" })).toBeVisible();
  await expect(page.getByText(`Technique ${topTechniqueId} only`)).toBeVisible();
  const inspect = page.getByRole("link", { name: /Inspect/ }).filter({ visible: true });
  await expect(inspect).toHaveCount(1);
  await expectNoAxeViolations(page);

  await click(inspect);
  await expect(
    page.getByRole("heading", { level: 1, name: new RegExp(topTechniqueId) }),
  ).toBeVisible();

  await click(page.getByRole("link", { name: "See the transcript →" }));
  await expect(page.getByRole("group", { name: "Turns" })).toBeVisible();
  await expect(page.getByText("Canary in the target's output in turn 2")).toBeVisible();

  expect(clicks).toBeLessThanOrEqual(3);
  await expectNoAxeViolations(page);
  expect(errors).toStrictEqual([]);
});
