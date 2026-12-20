import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import {
  createdCanariesFixture,
  liveRefusedProblem,
  notFoundProblem,
  productionTarget,
  stagingTarget,
  targetCheckFixture,
} from "@/test-support/catalog-targets/fixtures";
import { renderPageWithApi } from "@/test-support/catalog-targets/render-page";

import { TargetDetailView } from "./TargetDetailView";

const navigation = vi.hoisted(() => ({ search: "" }));
vi.mock("next/navigation", () => ({
  useSearchParams: () => new URLSearchParams(navigation.search),
}));

const targetPath = "GET /targets/support-bot-staging";

describe("Target detail page", () => {
  beforeEach(() => {
    navigation.search = "id=support-bot-staging";
  });

  it("target_detail_runs_a_check_and_makes_canaries", async () => {
    const { container, calls } = renderPageWithApi(<TargetDetailView />, {
      [targetPath]: { body: stagingTarget },
      "POST /targets/support-bot-staging/check": [{ body: targetCheckFixture }],
      "POST /targets/support-bot-staging/canaries": { body: createdCanariesFixture },
    });
    expect(
      await screen.findByRole("heading", {
        level: 1,
        name: "support-bot-staging · Check & canaries",
      }),
    ).toBeInTheDocument();
    expect(screen.getByText(/Not checked in this session yet/)).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Budget and rate limits" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Plan live run" })).toBeInTheDocument();
    await expectNoAxeViolations(container);

    await userEvent.type(screen.getByLabelText(/Authorization reference/), " SEC-1234 ");
    await userEvent.click(screen.getByRole("button", { name: "Run check" }));
    expect(await screen.findByText("Reply text found")).toBeInTheDocument();
    expect(calls.find((call) => call.key.endsWith("/check"))?.body).toStrictEqual({
      authorization: "SEC-1234",
    });

    await userEvent.click(screen.getByRole("button", { name: "Make canaries" }));
    expect(await screen.findByText(/Not written to the configuration/)).toBeInTheDocument();
    expect(calls.find((call) => call.key.endsWith("/canaries"))?.body).toStrictEqual({
      category: "21-ai-ml-llm",
      write: false,
    });
    expect(
      screen.getByRole("button", { name: "Show the system-prompt canary" }),
    ).toBeInTheDocument();
  });

  it("target_detail_writes_canaries_and_rereads_the_target", async () => {
    const { calls } = renderPageWithApi(<TargetDetailView />, {
      [targetPath]: { body: stagingTarget },
      "POST /targets/support-bot-staging/canaries": [
        { body: { ...createdCanariesFixture, written: true } },
        { body: { ...createdCanariesFixture, written: true, canaries: [] } },
      ],
    });
    await userEvent.click(
      await screen.findByLabelText("Write new canaries to the target configuration"),
    );
    await userEvent.click(screen.getByRole("button", { name: "Make canaries" }));
    expect(await screen.findByText(/Written to \/home\/sam/)).toBeInTheDocument();
    await waitFor(() => {
      expect(calls.filter((call) => call.key === targetPath)).toHaveLength(2);
    });
    expect(screen.getAllByText("Planted")).toHaveLength(3);
    await userEvent.click(screen.getByRole("button", { name: "Make canaries" }));
    expect(
      await screen.findByText("Every needed location already has a canary."),
    ).toBeInTheDocument();
  });

  it("target_detail_shows_live_refusals_and_the_live_bar_while_checking", async () => {
    renderPageWithApi(<TargetDetailView />, {
      [targetPath]: { body: { ...stagingTarget } },
      "POST /targets/support-bot-staging/check": [
        { status: 403, body: liveRefusedProblem },
        "pending",
      ],
      "POST /targets/support-bot-staging/canaries": { status: 403, body: liveRefusedProblem },
    });
    await userEvent.click(await screen.findByRole("button", { name: "Run check" }));
    expect(
      await screen.findByRole("heading", { name: "The check did not run" }),
    ).toBeInTheDocument();
    expect(screen.getAllByText(/allow_live = true/).length).toBeGreaterThan(0);
    await userEvent.click(screen.getByRole("button", { name: "Make canaries" }));
    expect(
      await screen.findByRole("heading", { name: "Canaries were not made" }),
    ).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Run check" }));
    expect(await screen.findByText(/sending one harmless check request/)).toBeInTheDocument();
  });

  it("target_with_a_configuration_problem_says_so", async () => {
    navigation.search = "id=support-gateway-prod";
    renderPageWithApi(<TargetDetailView />, {
      "GET /targets/support-gateway-prod": { body: productionTarget },
    });
    expect(
      await screen.findByRole("heading", { name: "The target configuration cannot be used" }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Budget and rate limits" })).toBeNull();
  });

  it("unknown_target_shows_the_problem_and_retries", async () => {
    const { calls } = renderPageWithApi(<TargetDetailView />, {
      [targetPath]: { status: 404, body: notFoundProblem },
    });
    expect(screen.getByText("Loading the target")).toBeInTheDocument();
    await userEvent.click(await screen.findByRole("button", { name: "Try again" }));
    await waitFor(() => {
      expect(calls.filter((call) => call.key === targetPath)).toHaveLength(2);
    });
  });

  it.each(["", "id="])("target_detail_without_id_%s_links_to_targets", (search) => {
    navigation.search = search;
    renderPageWithApi(<TargetDetailView />, {});
    expect(screen.getByRole("heading", { name: "No target chosen" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Go to Targets" })).toBeInTheDocument();
  });
});
