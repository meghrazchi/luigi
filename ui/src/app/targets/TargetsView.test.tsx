import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import {
  notFoundProblem,
  sessionLiveAllowed,
  sessionLiveOff,
  targetsFixture,
} from "@/test-support/catalog-targets/fixtures";
import { renderPageWithApi } from "@/test-support/catalog-targets/render-page";

import { TargetsView } from "./TargetsView";

const navigation = vi.hoisted(() => ({ push: vi.fn() }));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: navigation.push }),
}));

describe("Targets page", () => {
  it("targets_show_fixtures_and_live_apps_with_problems", async () => {
    const { container } = renderPageWithApi(<TargetsView />, {
      "GET /targets": { body: targetsFixture },
      "GET /session": { body: sessionLiveAllowed },
    });
    expect(screen.getByRole("heading", { level: 1, name: "Targets" })).toBeInTheDocument();
    expect(screen.getByText("fixture-chatbot")).toBeInTheDocument();
    expect(await screen.findByRole("table", { name: "Live app targets" })).toBeInTheDocument();
    expect(screen.getByText("/home/sam/luigi-scope.toml")).toBeInTheDocument();
    expect(screen.getByText(/support-gateway-prod.toml is missing/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Add app" })).toBeInTheDocument();
    expect(screen.queryByRole("note", { name: /Live mode is off/ })).toBeNull();
    await expectNoAxeViolations(container);
  });

  it("targets_without_apps_offer_add_app_and_say_live_is_off", async () => {
    navigation.push.mockClear();
    renderPageWithApi(<TargetsView />, {
      "GET /targets": { body: { ...targetsFixture, targets: [] } },
      "GET /session": { body: sessionLiveOff },
    });
    expect(await screen.findByText(/Live mode is off on this server/)).toBeInTheDocument();
    await userEvent.click(await screen.findByRole("button", { name: "Add an app" }));
    expect(navigation.push).toHaveBeenCalledWith("/targets/new/");
  });

  it("targets_with_a_broken_scope_file_say_so", async () => {
    renderPageWithApi(<TargetsView />, {
      "GET /targets": {
        body: { ...targetsFixture, targets: [], scope_problem: "it is writable by others" },
      },
    });
    expect(
      await screen.findByRole("heading", { name: "The scope file cannot be used" }),
    ).toBeInTheDocument();
    expect(screen.getByText(/it is writable by others/)).toBeInTheDocument();
  });

  it("targets_read_error_retries", async () => {
    const { calls } = renderPageWithApi(<TargetsView />, {
      "GET /targets": { status: 404, body: notFoundProblem },
    });
    expect(screen.getByText("Loading live targets")).toBeInTheDocument();
    await userEvent.click(await screen.findByRole("button", { name: "Try again" }));
    await waitFor(() => {
      expect(calls.filter((call) => call.key === "GET /targets")).toHaveLength(2);
    });
  });
});
