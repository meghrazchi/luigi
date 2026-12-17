import type { Page } from "@playwright/test";

import {
  asrMatrix,
  completedRun,
  coverageView,
  findingsView,
  runningRun,
  statsReport,
  topTechniques,
} from "../src/test-support/statistics-fixtures";

/**
 * Pages that the Overview and Stats pages link to and that other Phase 6 branches build. Next.js
 * prefetches visible links, so until those pages exist the static server answers 404 for them.
 */
const pagesOfOtherAreas = ["/runs/new/", "/runs/run/"];

/** Answers the API of the Overview and Stats pages with the design's numbers. */
export async function fakeStatisticsApi(page: Page): Promise<void> {
  const answers: Record<string, unknown> = {
    "/api/v1/stats": statsReport(),
    "/api/v1/stats/asr-matrix": asrMatrix,
    "/api/v1/stats/top-techniques": topTechniques,
    "/api/v1/coverage": coverageView,
    "/api/v1/findings": findingsView,
  };
  await page.route("**/api/v1/**", async (route) => {
    const url = new URL(route.request().url());
    let body = answers[url.pathname];
    if (url.pathname === "/api/v1/runs") {
      body = {
        runs: url.searchParams.get("status") === "running" ? [runningRun] : [completedRun],
        next_cursor: null,
      };
    }
    await route.fulfill(
      body === undefined
        ? { status: 404, contentType: "application/problem+json", body: "{}" }
        : { status: 200, contentType: "application/json", body: JSON.stringify(body) },
    );
  });
}

/** Console errors and page errors, without prefetches of pages other branches build. */
export function collectPageErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on("console", (message) => {
    if (message.type() !== "error") {
      return;
    }
    const resource = new URL(message.location().url || "about:blank");
    if (pagesOfOtherAreas.some((path) => resource.pathname.startsWith(path))) {
      return;
    }
    errors.push(message.text());
  });
  page.on("pageerror", (error) => {
    errors.push(error.message);
  });
  return errors;
}
