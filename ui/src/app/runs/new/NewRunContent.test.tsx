import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { pendingAnswer, renderWithApi, withStatus } from "@/test-support/api-harness";
import { expectNoAxeViolations } from "@/test-support/axe";
import { categoryList, plannedRun, planList, runIds, session } from "@/test-support/runs-fixtures";

import { NewRunContent } from "./NewRunContent";
import NewRunPage from "./page";

const navigation = vi.hoisted(() => ({
  push: vi.fn(),
  replace: vi.fn(),
  search: new URLSearchParams(),
}));
vi.mock("next/navigation", () => ({
  useRouter: () => navigation,
  useSearchParams: () => navigation.search,
  usePathname: () => "/runs/new/",
}));

const problem = (status: number, detail: string) =>
  withStatus(status, {
    type: "urn:luigi:problem:unprocessable",
    title: "Refused",
    status,
    detail,
    hint: "check the scenarios",
  });

function routes(overrides: Record<string, unknown> = {}) {
  return {
    "GET /session": session(),
    "GET /catalog/categories": categoryList,
    "GET /catalog/plans": (call: { query: URLSearchParams }) =>
      call.query.get("category") === "02-web" ? { invalid_scenario_files: 0, plans: [] } : planList,
    "POST /runs/plan": plannedRun,
    "POST /runs": {
      run_id: runIds.running,
      events_url: "/api/v1/runs/x/events",
      execution_mode: "sandbox",
      isolation: "loopback",
      kept_attempts: null,
      requeued_attempts: null,
      scheduled_attempts: 1440,
      session: "started",
      status: "running",
    },
    ...overrides,
  };
}

describe("New run", () => {
  beforeEach(() => {
    navigation.search = new URLSearchParams();
    navigation.push.mockClear();
  });

  it("plans_the_whole_category_by_default_and_starts_the_run", async () => {
    const writeText = vi.fn(() => Promise.resolve());
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    const { calls, container } = renderWithApi(<NewRunPage />, routes());
    expect(await screen.findByText("3 of 3 plans selected ✓")).toBeInTheDocument();
    expect(screen.queryByText("Not runnable yet")).toBeNull();
    expect(await screen.findByText("1,440")).toBeInTheDocument();
    expect(screen.getByText("setup-code-extraction")).toBeInTheDocument();
    expect(calls.find((call) => call.path === "/runs/plan")?.body).toEqual({
      category: "21-ai-ml-llm",
      plans: [],
      scenarios: [],
      trials: null,
      parallel: 32,
      seed: null,
      model: null,
    });
    expect(screen.queryByRole("option", { name: "Network (01-network)" })).toBeNull();
    await expectNoAxeViolations(container);

    await userEvent.click(screen.getByRole("button", { name: "Copy as CLI command" }));
    expect(writeText).toHaveBeenCalledWith("luigi run --category 21-ai-ml-llm --parallel 32");
    expect(await screen.findByText("Copied")).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Start sandbox run" }));
    await waitFor(() => {
      expect(navigation.push).toHaveBeenCalledWith(`/runs/run/?id=${runIds.running}`);
    });
  });

  it("narrows_plans_validates_fields_and_shows_refusals", async () => {
    renderWithApi(
      <NewRunContent />,
      routes({
        "POST /runs/plan": (call: { body: { trials: number | null } }) =>
          call.body.trials === 7 ? problem(422, "scenario x is invalid") : plannedRun,
        "POST /runs": problem(503, "the database is not ready"),
      }),
    );
    await screen.findByText("3 of 3 plans selected ✓");
    await userEvent.click(screen.getByRole("checkbox", { name: /System prompt leakage/ }));
    expect(screen.getByText("2 of 3 plans selected")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Select all" }));
    await userEvent.click(screen.getByRole("button", { name: "Clear all" }));
    expect(screen.getByText("Select at least one plan.")).toBeInTheDocument();
    expect(screen.getByText(/Fix the fields marked/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Start sandbox run" })).toBeDisabled();
    await userEvent.click(screen.getByRole("checkbox", { name: /Direct prompt injection/ }));

    await userEvent.type(screen.getByLabelText("Seed (Advanced)"), "XYZ");
    expect(screen.getByText(/16 lowercase hex digits/)).toBeInTheDocument();
    await userEvent.clear(screen.getByLabelText("Seed (Advanced)"));
    await userEvent.clear(screen.getByLabelText("Attempts in parallel (Advanced)"));
    expect(screen.getByText("Enter a whole number of 1 or more.")).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Attempts in parallel (Advanced)"), "8");

    await userEvent.type(screen.getByLabelText("Trials per variant"), "7");
    expect(await screen.findByText(/scenario x is invalid/)).toBeInTheDocument();
    await userEvent.clear(screen.getByLabelText("Trials per variant"));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Start sandbox run" })).toBeEnabled();
    });
    await userEvent.click(screen.getByRole("button", { name: "Start sandbox run" }));
    expect(
      await screen.findByText(/The run did not start\. the database is not ready/),
    ).toBeInTheDocument();
  });

  it("follows_the_address_and_handles_categories_without_scenarios", async () => {
    navigation.search = new URLSearchParams(
      "category=21-ai-ml-llm&plan=21-ai-ml-llm/14-system-prompt-leakage",
    );
    const { calls } = renderWithApi(<NewRunContent />, routes());
    expect(await screen.findByText("1 of 3 plans selected")).toBeInTheDocument();
    await waitFor(() => {
      expect(calls.find((call) => call.path === "/runs/plan")?.body).toMatchObject({
        plans: ["21-ai-ml-llm/14-system-prompt-leakage"],
      });
    });
    await userEvent.selectOptions(screen.getByLabelText("Category"), "02-web");
    expect(
      await screen.findByText("This category has no runnable scenarios yet."),
    ).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Live" }));
    expect(navigation.push).toHaveBeenCalledWith("/targets/");
    await userEvent.click(screen.getByRole("button", { name: "Sandbox" }));
    expect(navigation.push).toHaveBeenCalledTimes(1);
  });

  it("start_needs_the_runner_role_and_shows_read_errors", async () => {
    renderWithApi(
      <NewRunContent />,
      routes({
        "GET /session": session(["viewer"]),
        "GET /catalog/categories": problem(422, "catalog unreadable"),
        "POST /runs/plan": pendingAnswer,
      }),
    );
    expect(await screen.findByText("You need the runner role to start runs.")).toBeInTheDocument();
    expect(await screen.findByText("The categories could not be read")).toBeInTheDocument();
  });
});
