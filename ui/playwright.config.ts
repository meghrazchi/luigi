import { defineConfig, devices } from "@playwright/test";

const port = 4173;

/**
 * Playwright smoke tests of the built static export (ADR-0014, ADR-0047): every test is
 * independent and runs in parallel, on a desktop and a mobile viewport. Run `pnpm build` first.
 */
export default defineConfig({
  testDir: "./e2e",
  fullyParallel: true,
  forbidOnly: process.env.CI !== undefined,
  retries: process.env.CI === undefined ? 0 : 1,
  reporter: process.env.CI === undefined ? "list" : [["list"], ["html", { open: "never" }]],
  use: {
    baseURL: `http://127.0.0.1:${String(port)}`,
    trace: "retain-on-failure",
  },
  projects: [
    {
      name: "desktop",
      use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 } },
    },
    { name: "mobile", use: { ...devices["Pixel 7"] } },
  ],
  webServer: {
    command: "node scripts/serve-static.mjs",
    url: `http://127.0.0.1:${String(port)}/`,
    reuseExistingServer: process.env.CI === undefined,
    env: { PORT: String(port) },
  },
});
