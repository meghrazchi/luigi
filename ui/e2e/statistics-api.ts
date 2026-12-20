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
import { plansFixture } from "../src/test-support/catalog-targets/fixtures";
import { fakeApi } from "./support";

/** Answers the API of the Overview and Stats pages with the design's numbers. */
export async function fakeStatisticsApi(page: Page): Promise<void> {
  const answers: Record<string, unknown> = {
    "/stats": statsReport(),
    "/stats/asr-matrix": asrMatrix,
    "/stats/top-techniques": topTechniques,
    "/coverage": coverageView,
    "/catalog/plans": plansFixture,
    "/findings": findingsView,
  };
  await fakeApi(page, ({ path, searchParams }) => {
    if (path === "/runs") {
      return {
        runs: searchParams.get("status") === "running" ? [runningRun] : [completedRun],
        next_cursor: null,
      };
    }
    return answers[path];
  });
}
