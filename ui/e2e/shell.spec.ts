import { expect, test } from "@playwright/test";

import { fakeStatisticsApi } from "./statistics-api";
import { collectPageErrors, expectNoAxeViolations, storeApiToken } from "./support";

test.describe("with an API token in the session", () => {
  // The token of `luigi serve` is kept in session storage (ADR-0065); the static test server has
  // no API, and the shell pages make no API calls yet.
  test.beforeEach(async ({ page }) => {
    await storeApiToken(page);
  });

  test("shell_overview_renders_with_csp_and_no_axe_violations", async ({ page }) => {
    // The Overview reads the API, which the static test server does not have.
    await fakeStatisticsApi(page);
    const errors = collectPageErrors(page);
    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1, name: "Overview" })).toBeVisible();
    await expect(page.getByRole("banner")).toBeVisible();
    await expect(page.getByRole("main")).toBeVisible();
    await expectNoAxeViolations(page);
    expect(errors).toStrictEqual([]);
  });

  test("shell_navigation_reaches_runs_and_marks_it_current", async ({ page, isMobile }) => {
    await page.goto("/");
    if (isMobile) {
      await page.getByRole("button", { name: "Open navigation menu" }).click();
      const drawer = page.getByRole("dialog", { name: "Navigation menu" });
      await drawer.getByRole("link", { name: "Runs" }).click();
    } else {
      await page
        .getByRole("navigation", { name: "Primary navigation" })
        .getByRole("link", { name: "Runs" })
        .click();
    }
    await expect(page).toHaveURL(/\/runs\/$/);
    await expect(page.getByRole("heading", { level: 1, name: "Runs" })).toBeVisible();
    if (!isMobile) {
      await expect(
        page
          .getByRole("navigation", { name: "Primary navigation" })
          .getByRole("link", { name: "Runs" }),
      ).toHaveAttribute("aria-current", "page");
    }
  });

  test("shell_command_palette_opens_with_the_keyboard_and_navigates", async ({ page }) => {
    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1, name: "Overview" })).toBeVisible();
    await page.keyboard.press("Control+k");
    const palette = page.getByRole("dialog", { name: "Command palette" });
    await expect(palette).toBeVisible();
    await page.keyboard.type("findings");
    await page.keyboard.press("Enter");
    await expect(page.getByRole("heading", { level: 1, name: "Findings" })).toBeVisible();
  });

  test("shell_dialogs_open_without_csp_violations", async ({ page, isMobile }) => {
    // Radix dialogs and menus lock page scrolling; the lock must not inject an inline style
    // that the strict CSP blocks (ADR-0064).
    await fakeStatisticsApi(page);
    const errors = collectPageErrors(page);
    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1, name: "Overview" })).toBeVisible();
    await page.keyboard.press("Control+k");
    await expect(page.getByRole("dialog", { name: "Command palette" })).toBeVisible();
    await expect(page.locator("body")).toHaveAttribute("data-scroll-locked", "1");
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog", { name: "Command palette" })).toBeHidden();
    if (isMobile) {
      await page.getByRole("button", { name: "Open navigation menu" }).click();
      await expect(page.getByRole("dialog", { name: "Navigation menu" })).toBeVisible();
    } else {
      await page.getByRole("button", { name: /User menu/ }).click();
      await expect(page.getByRole("menu")).toBeVisible();
    }
    await expect(page.locator("body")).toHaveAttribute("data-scroll-locked", "1");
    expect(await page.locator("style").count()).toBe(0);
    expect(errors).toStrictEqual([]);
  });

  test("shell_skip_link_moves_focus_to_main", async ({ page, isMobile }) => {
    test.skip(isMobile, "Keyboard tabbing is a desktop journey.");
    await page.goto("/");
    await page.keyboard.press("Tab");
    const skipLink = page.getByRole("link", { name: "Skip to content" });
    await expect(skipLink).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(page.getByRole("main")).toBeFocused();
  });

  test("shell_unknown_page_shows_not_found", async ({ page }) => {
    await page.goto("/no-such-page/");
    await expect(page.getByRole("heading", { level: 1, name: "Page not found" })).toBeVisible();
  });
});

test("token_entry_without_a_token_explains_where_it_is_with_no_axe_violations", async ({
  page,
}) => {
  const errors = collectPageErrors(page);
  await page.goto("/runs/");
  await expect(page.getByRole("heading", { level: 1, name: "Connect to Luigi" })).toBeVisible();
  await expect(page.getByText("~/.local/state/luigi/api-token")).toBeVisible();
  await expect(page.getByLabel("API token")).toHaveAttribute("type", "password");
  await expectNoAxeViolations(page);
  expect(errors).toStrictEqual([]);
  expect(page.url()).not.toContain("token=");
});
