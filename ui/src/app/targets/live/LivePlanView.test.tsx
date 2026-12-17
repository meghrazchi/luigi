import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import {
  categoriesFixture,
  liveRefusedProblem,
  livePlanFixture,
  notFoundProblem,
  sessionLiveOff,
  stagingTarget,
} from "@/test-support/catalog-targets/fixtures";
import { renderPageWithApi } from "@/test-support/catalog-targets/render-page";

import { LivePlanView } from "./LivePlanView";

const navigation = vi.hoisted(() => ({ search: "", push: vi.fn() }));
vi.mock("next/navigation", () => ({
  useSearchParams: () => new URLSearchParams(navigation.search),
  useRouter: () => ({ push: navigation.push }),
}));

describe("Live run plan page", () => {
  beforeEach(() => {
    navigation.search = "target=support-bot-staging";
  });

  it("live_plan_shows_the_dry_run_and_never_a_start_button", async () => {
    const { container, calls } = renderPageWithApi(<LivePlanView />, {
      "GET /targets/support-bot-staging": { body: stagingTarget },
      "GET /catalog/categories": {
        body: {
          ...categoriesFixture,
          categories: [
            ...categoriesFixture.categories,
            { category: "22-web-apps", name: "Web applications", plans: 9, scenarios: 3 },
          ],
        },
      },
      "POST /live-runs/plan": { body: livePlanFixture },
    });
    expect(
      screen.getByRole("heading", { level: 1, name: "Live run dry run & confirmation" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("status", { name: "" })).toBeDefined();
    expect(await screen.findByText(/\(staging\) · nothing has been sent yet/)).toBeInTheDocument();
    await userEvent.click(await screen.findByRole("combobox", { name: "Category" }));
    await userEvent.click(
      await screen.findByRole("option", { name: "Web applications (22-web-apps)" }),
    );
    await userEvent.click(screen.getByRole("combobox", { name: "Category" }));
    await userEvent.click(
      await screen.findByRole("option", { name: "AI, ML and LLM systems (21-ai-ml-llm)" }),
    );
    await userEvent.type(screen.getByLabelText(/Trials per variant/), "5");
    await userEvent.type(screen.getByLabelText(/Authorization reference/), "SEC-1234");
    await userEvent.click(screen.getByRole("button", { name: "Make the dry run" }));
    expect(await screen.findByText(livePlanFixture.plan_hash)).toBeInTheDocument();
    expect(calls.find((call) => call.key === "POST /live-runs/plan")?.body).toStrictEqual({
      category: "21-ai-ml-llm",
      trials: 5,
      authorization: "SEC-1234",
      confirm_plan_hash: null,
      parallel: null,
      plans: [],
      scenarios: [],
      seed: null,
      target: "support-bot-staging",
    });
    expect(calls.map((call) => call.key)).not.toContain("POST /live-runs");
    expect(screen.queryByRole("button", { name: /start live/i })).toBeNull();
    await expectNoAxeViolations(container);
    await userEvent.click(screen.getByRole("button", { name: "Cancel to sandbox" }));
    expect(navigation.push).toHaveBeenCalledWith(
      expect.stringMatching(/^\/targets\/target\/\?id=support-bot-staging$/),
    );
  });

  it("live_plan_refused_when_live_is_off_shows_the_hint", async () => {
    renderPageWithApi(<LivePlanView />, {
      "GET /targets/support-bot-staging": { status: 404, body: notFoundProblem },
      "GET /session": { body: sessionLiveOff },
      "POST /live-runs/plan": { status: 403, body: liveRefusedProblem },
    });
    expect(await screen.findByText(/environment unknown/)).toBeInTheDocument();
    expect(
      await screen.findByRole("heading", { name: "The target could not be read" }),
    ).toBeInTheDocument();
    expect(await screen.findByText(/Live mode is off on this server \(/)).toBeInTheDocument();
    expect(screen.getByLabelText("Category")).toHaveValue("21-ai-ml-llm");
    await userEvent.click(screen.getByRole("button", { name: "Make the dry run" }));
    expect(
      await screen.findByRole("heading", { name: "Live mode is off on this server" }),
    ).toBeInTheDocument();
    expect(screen.getByText(`How to fix: ${liveRefusedProblem.hint}`)).toBeInTheDocument();
  });

  it("live_plan_other_errors_and_bad_trials", async () => {
    const { calls } = renderPageWithApi(<LivePlanView />, {
      "POST /live-runs/plan": {
        status: 422,
        body: { ...notFoundProblem, status: 422, detail: "the budget cannot cover one attempt" },
      },
    });
    await userEvent.type(screen.getByLabelText(/Trials per variant/), "0");
    await userEvent.click(screen.getByRole("button", { name: "Make the dry run" }));
    expect(screen.getByText("Enter a whole number of at least 1.")).toBeInTheDocument();
    expect(calls.map((call) => call.key)).not.toContain("POST /live-runs/plan");
    await userEvent.clear(screen.getByLabelText(/Trials per variant/));
    await userEvent.click(screen.getByRole("button", { name: "Make the dry run" }));
    expect(
      await screen.findByRole("heading", { name: "The live run could not be planned" }),
    ).toBeInTheDocument();
  });

  it.each(["", "target="])("live_plan_without_target_%s_asks_for_one", (search) => {
    navigation.search = search;
    renderPageWithApi(<LivePlanView />, {});
    expect(screen.getByRole("heading", { name: "No target chosen" })).toBeInTheDocument();
    expect(screen.queryByRole("status")).toBeNull();
  });
});
