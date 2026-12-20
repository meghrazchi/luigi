import AxeBuilder from "@axe-core/playwright";
import { expect, type BrowserContext, type Page } from "@playwright/test";

// Shared helpers of the Playwright smoke tests: the static test server has no API, so each test
// answers `/api/v1` itself, and every test fails on any console error, CSP violation or axe
// violation (ADR-0064).

const axeTags = ["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"];

/** Fails with the rule, the element and the summary of every WCAG 2.2 AA violation. */
export async function expectNoAxeViolations(page: Page): Promise<void> {
  const accessibility = await new AxeBuilder({ page }).withTags(axeTags).analyze();
  expect(
    accessibility.violations.map(
      (violation) =>
        `${violation.id}: ${violation.nodes.map((node) => `${node.html} ${node.failureSummary ?? ""}`).join(" | ")}`,
    ),
  ).toStrictEqual([]);
}

/**
 * Collects console errors (CSP violations included) and uncaught page errors. The only errors
 * left out are the browser's "Failed to load resource" lines for API answers a test chose to
 * fail; a missing page, script or style still fails the test.
 */
export function collectPageErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on("console", (message) => {
    if (message.type() !== "error") {
      return;
    }
    const url = message.location().url;
    const isApiAnswer = new URL(url || "about:blank").pathname.startsWith("/api/v1/");
    if (isApiAnswer && message.text().startsWith("Failed to load resource")) {
      return;
    }
    errors.push(`${message.text()} ${url}`.trim());
  });
  page.on("pageerror", (error) => {
    errors.push(error.message);
  });
  return errors;
}

/** Stores an API token in the session, as after the token screen (ADR-0065). */
export async function storeApiToken(page: Page): Promise<void> {
  await page.addInitScript(() => {
    window.sessionStorage.setItem("luigi.api-token", "e2e-token");
  });
}

/** One API request, as the fake API sees it: `path` is without `/api/v1` and decoded. */
export interface ApiRequest {
  method: string;
  path: string;
  searchParams: URLSearchParams;
}

/**
 * Answers `/api/v1` with `answer(request)` as JSON, or a 404 problem when it returns
 * `undefined`, for one page or every page of a browser context. Returns the paths of the POST
 * requests, in order.
 */
export async function fakeApi(
  target: Page | BrowserContext,
  answer: (request: ApiRequest) => unknown,
): Promise<string[]> {
  const posted: string[] = [];
  await target.route("**/api/v1/**", async (route) => {
    const url = new URL(route.request().url());
    const path = decodeURIComponent(url.pathname).replace(/^\/api\/v1/, "");
    const method = route.request().method();
    if (method === "POST") {
      posted.push(path);
    }
    const body = answer({ method, path, searchParams: url.searchParams });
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
  return posted;
}

/** An answer function from a table keyed by `"METHOD /path"` (such as `"GET /runs"`). */
export function answerFrom(table: Record<string, unknown>): (request: ApiRequest) => unknown {
  return ({ method, path }) => table[`${method} ${path}`];
}
