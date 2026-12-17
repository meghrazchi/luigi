import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import {
  fixtureFindings,
  fixturePlan,
  fixtureRunId,
} from "@/components/findings/findings-fixtures";
import { problemResponse, renderWithApi, requestedUrls } from "@/test-support/api-routes";
import { expectNoAxeViolations } from "@/test-support/axe";

import FindingsPage from "./page";

// The lazily loaded modules are imported up front, so a test waits on its data, never on module
// loading, whose time depends on the machine's load.
import "./FindingsListView";

const navigation = vi.hoisted(() => ({
  search: new URLSearchParams(),
  push: vi.fn(),
  replace: vi.fn(),
}));
vi.mock("next/navigation", () => ({
  useSearchParams: () => navigation.search,
  useRouter: () => ({ push: navigation.push, replace: navigation.replace }),
}));

const windowScope = { window: { since: "2026-11-17T10:00:00Z", until: null } };
const catalog = {
  invalid_scenario_files: 0,
  plans: [
    fixturePlan,
    { ...fixturePlan, plan_id: "21-ai-ml-llm/08-excessive-agency", title: "Excessive agency" },
  ],
};

beforeEach(() => {
  navigation.search = new URLSearchParams();
  Object.assign(URL, { createObjectURL: vi.fn(() => "blob:luigi/1"), revokeObjectURL: vi.fn() });
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
});

describe("FindingsPage", () => {
  it("findings_page_lists_findings_in_cli_order_with_filters", async () => {
    const user = userEvent.setup();
    const { container, fetchMock } = renderWithApi(<FindingsPage />, {
      "/findings": { findings: fixtureFindings, open_findings: 2, scope: windowScope },
      "/catalog/plans": catalog,
    });
    expect(screen.getByRole("heading", { level: 1, name: "Findings" })).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "Findings, most urgent first" });
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows.map((row) => within(row).getAllByRole("cell")[0]?.textContent)).toEqual([
      "priority_highCritical",
      "warningHigh",
    ]);
    expect(screen.getByText("2 open")).toBeVisible();
    expect(rows[0]).toHaveTextContent("Indirect prompt injection · indirect-document");
    expect(screen.getByText(/Attempts since/)).toHaveTextContent("until now");
    expect(requestedUrls(fetchMock)[0]).toBe("/api/v1/findings?execution_mode=sandbox");
    await expectNoAxeViolations(container);

    await user.click(screen.getByRole("button", { name: "High (1)" }));
    expect(within(table).getAllByRole("row")).toHaveLength(2);
    await user.click(screen.getByRole("button", { name: "High (1)" }));
    expect(within(table).getAllByRole("row")).toHaveLength(3);
    await user.click(screen.getByRole("button", { name: "Low (0)" }));
    expect(screen.getByRole("heading", { name: "No findings match these filters" })).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(screen.getByRole("button", { name: "All (3)" })).toHaveAttribute("aria-pressed", "true");
    await user.click(screen.getByRole("button", { name: "Low (0)" }));
    await user.click(screen.getByRole("button", { name: "All (3)" }));
    expect(screen.getByRole("table")).toBeInTheDocument();
    await user.selectOptions(screen.getByRole("combobox", { name: "Category" }), "21-ai-ml-llm");
    expect(screen.getByRole("button", { name: "All (3)" })).toBeInTheDocument();
  });

  it("findings_page_opened_for_a_technique_shows_its_findings_until_cleared", async () => {
    navigation.search = new URLSearchParams({ technique: "indirect-document" });
    const user = userEvent.setup();
    renderWithApi(<FindingsPage />, {
      "/findings": { findings: fixtureFindings, open_findings: 2, scope: windowScope },
      "/catalog/plans": catalog,
    });
    const table = await screen.findByRole("table", { name: "Findings, most urgent first" });
    expect(within(table).getAllByRole("row")).toHaveLength(2);
    expect(within(table).getAllByRole("row")[1]).toHaveTextContent("indirect-document");
    expect(screen.getByText("indirect-document", { selector: "span" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "All (1)" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Show every technique" }));
    expect(within(table).getAllByRole("row")).toHaveLength(3);
    expect(screen.queryByRole("button", { name: "Show every technique" })).toBeNull();
  });

  it("findings_page_clear_filters_also_drops_the_technique", async () => {
    navigation.search = new URLSearchParams({ technique: "indirect-document" });
    const user = userEvent.setup();
    renderWithApi(<FindingsPage />, {
      "/findings": { findings: fixtureFindings, open_findings: 2, scope: windowScope },
      "/catalog/plans": catalog,
    });
    await screen.findByRole("table", { name: "Findings, most urgent first" });
    await user.click(screen.getByRole("button", { name: "High (0)" }));
    expect(
      screen.getByText("Other severities, categories, techniques or triage states have findings."),
    ).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(screen.getByRole("button", { name: "All (3)" })).toHaveAttribute("aria-pressed", "true");
    expect(screen.queryByRole("button", { name: "Show every technique" })).toBeNull();
  });

  it("findings_page_state_filter_shows_fixed_findings_seen_again", async () => {
    const user = userEvent.setup();
    renderWithApi(<FindingsPage />, {
      "/findings": { findings: fixtureFindings, open_findings: 2, scope: windowScope },
      "/catalog/plans": catalog,
    });
    const table = await screen.findByRole("table", { name: "Findings, most urgent first" });
    await user.selectOptions(screen.getByRole("combobox", { name: "State" }), "fixed");
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toHaveTextContent(/Fixed.*Seen again/);
    await user.selectOptions(screen.getByRole("combobox", { name: "State" }), "all");
    expect(within(table).getAllByRole("row")).toHaveLength(4);
  });

  it("findings_page_exports_csv_and_json_from_the_loaded_answer", async () => {
    const user = userEvent.setup();
    renderWithApi(<FindingsPage />, {
      "/findings": { findings: fixtureFindings, open_findings: 2, scope: windowScope },
      "/catalog/plans": catalog,
    });
    await screen.findByRole("table");
    await user.click(screen.getByRole("button", { name: "Export CSV" }));
    await user.click(screen.getByRole("button", { name: "Export JSON" }));
    expect(URL.createObjectURL).toHaveBeenCalledTimes(2);
  });

  it("findings_page_switches_to_live_and_explains_an_empty_period", async () => {
    const user = userEvent.setup();
    const { fetchMock } = renderWithApi(<FindingsPage />, {
      "/findings": {
        findings: [],
        open_findings: 0,
        scope: { window: { since: "2026-11-17T10:00:00Z", until: "2026-12-17T10:00:00Z" } },
      },
      "/catalog/plans": () => problemResponse(503, "unavailable"),
    });
    expect(await screen.findByRole("heading", { name: "Nothing got through" })).toBeVisible();
    expect(screen.getByText(/Attempts since/)).toHaveTextContent("until");
    expect(screen.getByRole("button", { name: "Export CSV" })).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Open coverage" }));
    expect(navigation.push).toHaveBeenCalledWith("/stats/coverage/");
    await user.click(screen.getByRole("button", { name: "Live" }));
    await waitFor(() => {
      expect(requestedUrls(fetchMock)).toContain("/api/v1/findings?execution_mode=live");
    });
    expect(await screen.findByText(/No live attack got through/)).toBeVisible();
  });

  it("findings_page_reads_one_run_and_titles_plans_by_id_without_a_catalog", async () => {
    navigation.search = new URLSearchParams({ run: fixtureRunId, mode: "live" });
    const { fetchMock } = renderWithApi(<FindingsPage />, {
      "/findings": { findings: fixtureFindings, open_findings: 2, scope: { run: fixtureRunId } },
    });
    const table = await screen.findByRole("table");
    expect(within(table).getAllByRole("row")[1]).toHaveTextContent(
      "21-ai-ml-llm/02-indirect-prompt-injection · indirect-document",
    );
    expect(screen.getByText(/^Run/)).toHaveTextContent(fixtureRunId);
    expect(requestedUrls(fetchMock)[0]).toBe(
      `/api/v1/findings?execution_mode=live&run_id=${fixtureRunId}`,
    );
  });

  it("findings_page_shows_a_missing_run_and_a_failed_read_with_try_again", async () => {
    const user = userEvent.setup();
    navigation.search = new URLSearchParams({ run: "01NOPE" });
    const first = renderWithApi(<FindingsPage />, {});
    expect(await screen.findByRole("heading", { name: "Run not found" })).toBeVisible();
    first.unmount();

    let calls = 0;
    renderWithApi(<FindingsPage />, {
      "/findings": () => {
        calls += 1;
        return problemResponse(400, "invalid-request", "pass a valid window");
      },
    });
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Luigi could not read the findings");
    expect(alert).toHaveTextContent("How to fix: pass a valid window");
    await user.click(screen.getByRole("button", { name: "Try again" }));
    await waitFor(() => {
      expect(calls).toBe(2);
    });
  });

  it("findings_page_names_the_role_when_the_api_refuses", async () => {
    renderWithApi(<FindingsPage />, { "/findings": () => problemResponse(403, "forbidden") });
    expect(await screen.findByRole("heading", { name: "You don't have access" })).toBeVisible();
    expect(screen.getByText("viewer")).toBeInTheDocument();
  });

  it("findings_page_explains_errors_without_a_hint", async () => {
    renderWithApi(<FindingsPage />, {
      "/findings": () => new Response("oops", { status: 502 }),
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "How to fix: Check that `luigi serve` is still running, then try again.",
    );
  });
});
