import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

// Settings, audit, keys, help and setup on the built export. The static server has no API, so
// each test answers `/api/v1` with fixtures (test data only).

const axeTags = ["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"];

const session = {
  mode: "local",
  user: "sam",
  roles: ["viewer", "runner", "analyst", "live-requester", "live-approver", "admin"],
  live: {
    allow_live: false,
    can_start_live_runs: false,
    start_live_runs: "confirm live runs in the CLI",
  },
};

const auditPage = {
  head_sequence: 2,
  next_cursor: null,
  records: [
    {
      sequence: 2,
      audit_id: "01M9WK12AB9C0000000000000B",
      occurred_at: "2026-12-16T09:06:12Z",
      actor: { kind: "cli-user", user: "sam" },
      action: "run.start",
      target: "01M9WK12AB9C00000000000000",
      safety_decision: { decision: "allowed" },
      details: { profile: "loopback-fixtures" },
      previous_hash: "blake3:111111111111aaaa",
      entry_hash: "blake3:222222222222aaaa",
    },
    {
      sequence: 1,
      audit_id: "01M9WK12AB9C0000000000000A",
      occurred_at: "2026-12-16T08:06:12Z",
      actor: { kind: "mcp-client", client: "agent" },
      action: "live.dry-run",
      target: "support-bot-staging",
      safety_decision: { decision: "blocked", violations: ["live mode is off"] },
      details: null,
      previous_hash: "blake3:000000000000aaaa",
      entry_hash: "blake3:111111111111aaaa",
    },
  ],
};

const answers: Record<string, unknown> = {
  "/session": session,
  "/version": { luigi_version: "0.7.0", api_version: "v1" },
  "/health": { status: "ok" },
  "/runs": { next_cursor: null, runs: [] },
  "/audit": auditPage,
};

async function withApi(page: Page, overrides: Record<string, unknown> = {}): Promise<string[]> {
  const routes = { ...answers, ...overrides };
  const errors: string[] = [];
  page.on("console", (message) => {
    if (message.type() === "error") {
      errors.push(message.text());
    }
  });
  page.on("pageerror", (error) => {
    errors.push(error.message);
  });
  await page.addInitScript(() => {
    window.sessionStorage.setItem("luigi.api-token", "e2e-token");
  });
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname.replace("/api/v1", "");
    const body = routes[path];
    await route.fulfill(
      body === undefined
        ? { status: 404, contentType: "application/problem+json", body: "{}" }
        : { status: 200, contentType: "application/json", body: JSON.stringify(body) },
    );
  });
  return errors;
}

/**
 * Known errors outside this area: Radix dialogs (palette, drawers) inject a scroll-lock style
 * that the strict CSP blocks, reported to the shell owner; and Next prefetches links to pages
 * other areas build (`/runs/new/`, `/targets/new/`), which are 404 until they merge.
 */
function withoutKnownShellErrors(errors: string[]): string[] {
  return errors.filter(
    (error) =>
      !error.startsWith("Applying inline style violates") &&
      !error.startsWith("Failed to load resource: the server responded with a status of 404"),
  );
}

async function expectNoAxeViolations(page: Page): Promise<void> {
  const accessibility = await new AxeBuilder({ page }).withTags(axeTags).analyze();
  expect(accessibility.violations.map((violation) => violation.id)).toStrictEqual([]);
}

test("settings_shows_the_session_and_signs_out", async ({ page }) => {
  const errors = await withApi(page);
  await page.goto("/settings/");
  await expect(page.getByRole("heading", { level: 1, name: "Settings" })).toBeVisible();
  await expect(page.getByText("Luigi 0.7.0 · API v1")).toBeVisible();
  await expect(page.getByText("Safe default")).toBeVisible();
  await expectNoAxeViolations(page);
  await page.getByRole("combobox", { name: "Time zone" }).selectOption("Asia/Tokyo");
  expect(await page.evaluate(() => window.localStorage.getItem("luigi.time-zone"))).toBe(
    "Asia/Tokyo",
  );
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Connect to Luigi" })).toBeVisible();
  expect(errors).toStrictEqual([]);
});

test("audit_log_lists_records_and_opens_details", async ({ page, isMobile }) => {
  const errors = await withApi(page);
  await page.goto("/settings/audit/");
  await expect(page.getByRole("heading", { level: 1, name: "Audit log" })).toBeVisible();
  await expect(page.getByText(/Hash links unbroken · records 1–2 of 2/)).toBeVisible();
  await expectNoAxeViolations(page);
  if (isMobile) {
    await page.getByRole("list", { name: "Audit records" }).getByRole("button").first().click();
  } else {
    await page.getByRole("button", { name: "Details of record 2" }).click();
  }
  const drawer = page.getByRole("dialog", { name: "Audit record 2" });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByText("blake3:111111111111aaaa")).toBeVisible();
  expect(withoutKnownShellErrors(errors)).toStrictEqual([]);
});

test("keys_page_is_read_only_guidance", async ({ page }) => {
  const errors = await withApi(page);
  await page.goto("/settings/keys/");
  await expect(
    page.getByRole("heading", { level: 1, name: "Keys, MCP and retention" }),
  ).toBeVisible();
  await expect(page.getByText("Off (default)")).toBeVisible();
  await expectNoAxeViolations(page);
  expect(errors).toStrictEqual([]);
});

test("help_glossary_is_searchable", async ({ page }) => {
  const errors = await withApi(page);
  await page.goto("/help/");
  await expect(page.getByRole("heading", { level: 1, name: "Help and glossary" })).toBeVisible();
  await page.getByLabel("Search the glossary").fill("wilson");
  await expect(page.getByText("Wilson interval", { exact: true })).toBeVisible();
  await expectNoAxeViolations(page);
  expect(errors).toStrictEqual([]);
});

test("setup_walks_to_the_first_run", async ({ page }) => {
  const errors = await withApi(page);
  await page.goto("/setup/");
  await expect(page.getByRole("heading", { level: 1, name: "Welcome to Luigi" })).toBeVisible();
  await expectNoAxeViolations(page);
  await page.getByRole("checkbox").check();
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByText("Runs can be stored and read")).toBeVisible();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Skip" }).click();
  await expect(page.getByRole("link", { name: "Start a first sandbox run" })).toHaveAttribute(
    "href",
    "/runs/new/",
  );
  expect(withoutKnownShellErrors(errors)).toStrictEqual([]);
});

test("palette_lists_active_runs_and_settings_pages", async ({ page }) => {
  await withApi(page, {
    "/runs": {
      next_cursor: null,
      runs: [
        {
          run_id: "01J9X8B2000000000000000000",
          status: "running",
          execution_mode: "sandbox",
          profile: "loopback-fixtures",
          trigger: "ui",
          started_at: "2026-12-16T09:00:00Z",
          finished_at: null,
          planned_attempts: 480,
          scheduled_attempts: 320,
          finished_attempts: 312,
        },
      ],
    },
  });
  await page.goto("/help/");
  await expect(page.getByRole("heading", { level: 1, name: "Help and glossary" })).toBeVisible();
  await page.keyboard.press("Control+k");
  const palette = page.getByRole("dialog", { name: "Command palette" });
  await expect(
    palette.getByRole("option", { name: /Run 01J9X8B2000000000000000000/ }),
  ).toBeVisible();
  await page.keyboard.type("audit");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { level: 1, name: "Audit log" })).toBeVisible();
});
