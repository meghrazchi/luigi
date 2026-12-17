import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";

import { chromium, expect, test } from "@playwright/test";
import lighthouse, { desktopConfig } from "lighthouse";

import { fakeAllRoutesApi, fixtureFindingKey } from "../all-routes-api";
import { runIds } from "../../src/test-support/runs-fixtures";

// Lighthouse lab runs of representative pages for the performance budgets of ADR-0014. Each run
// gets a fresh Chromium (empty cache) whose pages carry an API token and the fixture API of
// `all-routes-api.ts`, so Lighthouse measures the real pages with data, not the token screen.
// The budget is "on the local server", so the desktop preset runs without simulated network or
// CPU throttling (`throttlingMethod: "provided"`); the fixture answers come back at once, so the
// numbers measure the UI, not API latency. Lab mode has no interaction to next paint: total
// blocking time is its proxy. The reports go to `.lighthouseci/`, where `lhci assert` checks the
// budgets of `lighthouserc.json`.

/** The pages measured: the main journeys of the MVP (Overview, runs, a run, findings, stats). */
const measuredPaths = [
  "/",
  "/runs/",
  `/runs/run/?id=${runIds.completed}`,
  "/findings/",
  `/findings/finding/?key=${fixtureFindingKey}`,
  "/stats/",
];

/** The desktop preset, measured as served on loopback (ADR-0014 "on the local server"). */
const localServerConfig = {
  ...desktopConfig,
  settings: { ...desktopConfig.settings, throttlingMethod: "provided" as const },
};

/** Runs per page; `lhci assert` takes the median run (ADR-0013: one sample is not a result). */
const runsPerPage = 3;

const baseUrl = `http://127.0.0.1:${process.env.PERFORMANCE_PORT ?? "4174"}`;
const reportDirectory = path.join(import.meta.dirname, "..", "..", ".lighthouseci");

/** A free TCP port on the loopback interface, for Chromium's remote debugging. */
async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      server.close(() => {
        if (address === null || typeof address === "string") {
          reject(new Error("no port"));
          return;
        }
        resolve(address.port);
      });
    });
  });
}

test.describe.configure({ mode: "serial" });

test.beforeAll(() => {
  rmSync(reportDirectory, { recursive: true, force: true });
  mkdirSync(reportDirectory, { recursive: true });
});

for (const measuredPath of measuredPaths) {
  for (let run = 1; run <= runsPerPage; run += 1) {
    test(`lighthouse ${measuredPath} run ${String(run)}`, async () => {
      const port = await freePort();
      const profile = mkdtempSync(path.join(tmpdir(), "luigi-lighthouse-"));
      const context = await chromium.launchPersistentContext(profile, {
        channel: "chromium",
        headless: true,
        args: [`--remote-debugging-port=${String(port)}`],
      });
      try {
        await context.addInitScript(() => {
          window.sessionStorage.setItem("luigi.api-token", "lighthouse-token");
        });
        await fakeAllRoutesApi(context);
        const result = await lighthouse(
          `${baseUrl}${measuredPath}`,
          { port, output: "json", logLevel: "error" },
          localServerConfig,
        );
        expect(result).toBeDefined();
        const report = result?.lhr;
        expect(report?.runtimeError).toBeUndefined();
        if (report === undefined) {
          return;
        }
        const audits = report.audits;
        const value = (id: string) => audits[id]?.numericValue ?? Number.NaN;
        process.stdout.write(
          `${measuredPath} #${String(run)}: LCP ${value("largest-contentful-paint").toFixed(0)} ms · ` +
            `TBT ${value("total-blocking-time").toFixed(0)} ms · ` +
            `CLS ${value("cumulative-layout-shift").toFixed(3)} · ` +
            `a11y ${String(report.categories.accessibility?.score ?? "n/a")}\n`,
        );
        writeFileSync(
          path.join(reportDirectory, `lhr-${String(Date.now())}.json`),
          JSON.stringify(report),
        );
      } finally {
        await context.close();
        rmSync(profile, { recursive: true, force: true });
      }
    });
  }
}
