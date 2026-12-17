import { defineConfig, devices } from "@playwright/test";

const port = Number(process.env.PERFORMANCE_PORT ?? "4174");

/**
 * The performance budgets of ADR-0014 on the built static export (`pnpm lighthouse`): Lighthouse
 * lab runs of representative pages and the run page under 1,000 events per second. One test at a
 * time, so the measurements do not slow each other down. Run `pnpm build` first.
 */
export default defineConfig({
  testDir: "./e2e/performance",
  testMatch: "*.run.ts",
  workers: 1,
  fullyParallel: false,
  forbidOnly: process.env.CI !== undefined,
  timeout: 120_000,
  reporter: "list",
  use: {
    ...devices["Desktop Chrome"],
    baseURL: `http://127.0.0.1:${String(port)}`,
    viewport: { width: 1440, height: 900 },
  },
  webServer: {
    command: "node scripts/serve-static.mjs",
    url: `http://127.0.0.1:${String(port)}/`,
    reuseExistingServer: false,
    env: { PORT: String(port) },
  },
});
