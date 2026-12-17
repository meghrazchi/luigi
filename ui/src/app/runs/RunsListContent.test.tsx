import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { renderWithApi, withStatus } from "@/test-support/api-harness";
import { expectNoAxeViolations } from "@/test-support/axe";
import { runIds, runListing, runPage, runSummary, session } from "@/test-support/runs-fixtures";

import RunsPage from "./page";
import { RunsListContent } from "./RunsListContent";

const navigation = vi.hoisted(() => ({ push: vi.fn(), replace: vi.fn() }));
vi.mock("next/navigation", () => ({
  useRouter: () => navigation,
  useSearchParams: () => new URLSearchParams(),
  usePathname: () => "/runs/",
}));

const summaryRoutes = {
  [`GET /runs/${runIds.running}/summary`]: runSummary(),
  [`GET /runs/${runIds.completed}/summary`]: runSummary({
    attack_success: {
      overall: {
        rate: { status: "not-enough-data", decisive: 4 },
        counts: { held: 2, failed: 2, inconclusive: 0 },
      },
      by_mode: [],
    },
  }),
  [`GET /runs/${runIds.interrupted}/summary`]: withStatus(500, {
    type: "urn:luigi:problem:internal",
    title: "Internal",
    status: 500,
    detail: "boom",
    hint: "retry",
  }),
};

describe("Runs list", () => {
  it("lists_runs_with_rates_filters_and_paging", async () => {
    const { calls, container } = renderWithApi(<RunsPage />, {
      "GET /session": session(),
      "GET /runs": (call: { query: URLSearchParams }) =>
        call.query.get("cursor") === null
          ? { ...runPage, next_cursor: runIds.interrupted }
          : { runs: [runListing({ run_id: runIds.previous })], next_cursor: null },
      ...summaryRoutes,
      [`GET /runs/${runIds.previous}/summary`]: runSummary(),
    });
    const table = await screen.findByRole("table", { name: "Runs, newest first" });
    expect(screen.getByRole("heading", { level: 1, name: "Runs" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "New run" })).toBeInTheDocument();
    await waitFor(() => {
      expect(within(table).getAllByText(/provisional/)).not.toHaveLength(0);
    });
    expect(within(table).getByText("Not enough data (n = 4)")).toBeInTheDocument();
    await waitFor(
      () => {
        expect(within(table).getByText("Not available")).toBeInTheDocument();
      },
      { timeout: 3000 },
    );
    expect(calls.find((call) => call.path === "/runs")?.query.get("execution_mode")).toBe(
      "sandbox",
    );
    await expectNoAxeViolations(container);

    await userEvent.click(screen.getByRole("button", { name: "Older runs" }));
    await screen.findByText("Page 2");
    await userEvent.click(screen.getByRole("button", { name: "Newer runs" }));
    await screen.findByText("Page 1");

    await userEvent.click(screen.getByRole("button", { name: "Both" }));
    await userEvent.selectOptions(screen.getByLabelText("Status"), "running");
    await waitFor(() => {
      const last = calls.filter((call) => call.path === "/runs").at(-1);
      expect(last?.query.get("status")).toBe("running");
      expect(last?.query.get("execution_mode")).toBeNull();
    });
  });

  it("explains_no_runs_and_no_matches", async () => {
    renderWithApi(<RunsListContent />, {
      "GET /session": session(),
      "GET /runs": { runs: [], next_cursor: null },
    });
    await screen.findByRole("heading", { name: "No runs match" });
    await userEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    await screen.findByRole("heading", { name: "No runs yet" });
    await userEvent.click(screen.getByRole("button", { name: "New run" }));
    expect(navigation.push).toHaveBeenCalledWith("/runs/new/");
  });

  it("hides_new_run_without_the_runner_role_and_shows_errors_in_place", async () => {
    renderWithApi(<RunsListContent />, {
      "GET /session": session(["viewer"]),
      "GET /runs": withStatus(503, {
        type: "urn:luigi:problem:unavailable",
        title: "Unavailable",
        status: 503,
        detail: "the database is not ready",
        hint: "run luigi doctor",
      }),
    });
    expect(
      await screen.findByText("the database is not ready", {}, { timeout: 3000 }),
    ).toBeInTheDocument();
    expect(screen.getByText("How to fix: run luigi doctor")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "New run" })).toBeNull();
  });

  it("no_runs_without_the_runner_role_offers_no_action", async () => {
    renderWithApi(<RunsListContent />, {
      "GET /session": session(["viewer"]),
      "GET /runs": { runs: [], next_cursor: null },
    });
    await userEvent.click(await screen.findByRole("button", { name: "Clear filters" }));
    await screen.findByRole("heading", { name: "No runs yet" });
    expect(screen.queryByRole("button", { name: "New run" })).toBeNull();
  });
});
