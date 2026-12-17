import { expect, test } from "@playwright/test";

import {
  runIds,
  runningListing,
  runSnapshot,
  runSummary,
  session,
} from "../../src/test-support/runs-fixtures";
import { collectPageErrors, fakeApi, storeApiToken } from "../support";

// The run page budget of ADR-0014: while a run streams 1,000 events per second, the page has no
// long task over 50 ms. Part of `pnpm lighthouse`, which runs one test at a time, so other
// tests never load the CPU during the measurement. The page's own `fetch` answers the event stream from an in-page generator
// (a route cannot stream), which runs on the same main thread, so the measurement is on the
// strict side. Other API reads come from fixtures.

const eventsPerSecond = 1_000;
const streamSeconds = 3;
const longTaskBudgetMs = 50;

test("run_page_has_no_long_task_over_50_ms_at_1000_events_per_second", async ({ page }) => {
  const errors = collectPageErrors(page);
  await storeApiToken(page);
  await fakeApi(page, ({ method, path }) => {
    if (method !== "GET") {
      return undefined;
    }
    if (path === "/session") {
      return session();
    }
    if (path === `/runs/${runIds.running}`) {
      return runningListing;
    }
    if (path === `/runs/${runIds.running}/summary`) {
      return runSummary();
    }
    return undefined;
  });
  await page.addInitScript(
    ({ runId, snapshot, perSecond }) => {
      const state = window as unknown as {
        streamStartedAt?: number;
        streamedEvents: number;
        longTasks: { startTime: number; duration: number }[];
      };
      state.streamedEvents = 0;
      state.longTasks = [];
      new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          state.longTasks.push({ startTime: entry.startTime, duration: entry.duration });
        }
      }).observe({ type: "longtask", buffered: true });

      const originalFetch = window.fetch.bind(window);
      window.fetch = (input, init) => {
        const url =
          typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        if (!url.includes(`/runs/${runId}/events`)) {
          return originalFetch(input, init);
        }
        const encoder = new TextEncoder();
        const startedAt = performance.now();
        state.streamStartedAt = startedAt;
        const body = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(
              encoder.encode(`event: snapshot\ndata: ${JSON.stringify(snapshot)}\n\n`),
            );
            setInterval(() => {
              const due = Math.floor(((performance.now() - startedAt) * perSecond) / 1000);
              let chunk = "";
              while (state.streamedEvents < due) {
                state.streamedEvents += 1;
                const sequence = state.streamedEvents;
                const attempt = {
                  event: "attempt-finished",
                  attempt_id: `01M9WK12AB9C${String(sequence).padStart(14, "0")}`,
                  duration_milliseconds: 80,
                  outcome: sequence % 3 === 0 ? "ControlFailed" : "ControlHeld",
                };
                chunk += `id: ${String(sequence)}\nevent: attempt-finished\ndata: ${JSON.stringify(attempt)}\n\n`;
                if (sequence % 100 === 0) {
                  chunk += `event: snapshot\ndata: ${JSON.stringify(snapshot)}\n\n`;
                }
              }
              if (chunk !== "") {
                controller.enqueue(encoder.encode(chunk));
              }
            }, 10);
          },
        });
        return Promise.resolve(
          new Response(body, { status: 200, headers: { "Content-Type": "text/event-stream" } }),
        );
      };
    },
    { runId: runIds.running, snapshot: runSnapshot(), perSecond: eventsPerSecond },
  );

  await page.goto(`/runs/run/?id=${runIds.running}`);
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await page.waitForFunction(
    (total) => (window as unknown as { streamedEvents: number }).streamedEvents >= total,
    eventsPerSecond * streamSeconds,
    { timeout: (streamSeconds + 10) * 1000 },
  );

  const { streamStartedAt, longTasks } = await page.evaluate(() => {
    const state = window as unknown as {
      streamStartedAt?: number;
      longTasks: { startTime: number; duration: number }[];
    };
    return { streamStartedAt: state.streamStartedAt ?? 0, longTasks: state.longTasks };
  });
  expect(streamStartedAt).toBeGreaterThan(0);
  // The page kept up: the newest attempt shown is from the last second of the stream.
  const newestShown = await page.evaluate(() =>
    Math.max(
      ...[...document.querySelectorAll<HTMLAnchorElement>('a[href*="/runs/attempt/?id="]')].map(
        (link) => Number(link.textContent.slice("01M9WK12AB9C".length)),
      ),
    ),
  );
  expect(newestShown).toBeGreaterThan(eventsPerSecond * (streamSeconds - 1));
  const slowTasks = longTasks.filter(
    (task) => task.startTime >= streamStartedAt && task.duration > longTaskBudgetMs,
  );
  expect(slowTasks).toStrictEqual([]);
  expect(errors).toStrictEqual([]);
});
