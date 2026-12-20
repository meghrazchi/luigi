import { readdirSync } from "node:fs";
import path from "node:path";

import { expect, test } from "@playwright/test";

import { allRoutes, fakeAllRoutesApi } from "./all-routes-api";
import { collectPageErrors, expectNoAxeViolations, storeApiToken } from "./support";

// The axe sweep of ADR-0015: every page of the export, with fixture data loaded, has no WCAG 2.2
// AA violation, no console error and no CSP violation, on desktop and mobile.

/** The routes of `src/app`: every folder with a `page.tsx`, as `/folder/`. */
function pageRoutesOnDisk(): string[] {
  const appDirectory = path.join(import.meta.dirname, "..", "src", "app");
  return readdirSync(appDirectory, { recursive: true, encoding: "utf8" })
    .filter((file) => path.basename(file) === "page.tsx")
    .map((file) => {
      const folder = path.dirname(file).split(path.sep).join("/");
      return folder === "." ? "/" : `/${folder}/`;
    })
    .sort();
}

test("the_route_list_names_every_page_of_the_export", () => {
  const listed = allRoutes.map((route) => route.path.split("?")[0] ?? route.path).sort();
  expect(listed).toStrictEqual(pageRoutesOnDisk());
});

for (const route of allRoutes) {
  test(`route_${route.path}_has_no_axe_violations_with_fixture_data`, async ({ page }) => {
    const errors = collectPageErrors(page);
    await storeApiToken(page);
    await fakeAllRoutesApi(page);
    await page.goto(route.path);
    await expect(page.getByRole("heading", { level: 1, name: route.heading })).toBeVisible();
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
    await expectNoAxeViolations(page);
    expect(errors).toStrictEqual([]);
  });
}
