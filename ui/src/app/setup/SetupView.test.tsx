import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { readTimeZonePreference } from "@/components/local-time/time-zone-preference";
import { expectNoAxeViolations } from "@/test-support/axe";
import {
  createFakeApi,
  problemResponse,
  renderWithApi,
  runningRunsFixture,
  sessionFixture,
  versionFixture,
} from "@/test-support/settings-area-api";

import { SetupView } from "./SetupView";

afterEach(() => {
  window.localStorage.clear();
});

function healthyApi(overrides: Record<string, unknown> = {}) {
  return createFakeApi({
    "/health": { status: "ok" },
    "/version": versionFixture,
    "/runs": runningRunsFixture,
    "/session": sessionFixture,
    ...overrides,
  });
}

const continueButton = () => screen.getByRole("button", { name: "Continue" });

describe("Setup wizard", () => {
  it("setup_walks_every_step_to_the_first_run", async () => {
    const { container } = renderWithApi(<SetupView />, healthyApi());
    expect(screen.getByRole("heading", { level: 1, name: "Welcome to Luigi" })).toBeInTheDocument();
    expect(await screen.findByText("Local mode · v0.7.0")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Back" })).toBeDisabled();
    expect(continueButton()).toBeDisabled();
    expect(screen.getByText("Accept the terms of use to continue.")).toBeInTheDocument();
    await expectNoAxeViolations(container);
    await userEvent.click(screen.getByRole("checkbox", { name: /I accept the terms of use/ }));
    await userEvent.click(continueButton());

    expect(
      screen.getByRole("heading", { level: 2, name: "2. Server and database" }),
    ).toBeInTheDocument();
    expect(await screen.findByText("Luigi 0.7.0 answers on API v1")).toBeInTheDocument();
    await waitFor(() => {
      expect(continueButton()).toBeEnabled();
    });
    expect(screen.getAllByText("Ready")).toHaveLength(2);
    await userEvent.click(screen.getByRole("button", { name: "Check again" }));
    await userEvent.click(continueButton());

    expect(screen.getByText("luigi doctor")).toBeInTheDocument();
    await userEvent.click(continueButton());

    await userEvent.selectOptions(
      screen.getByRole("combobox", { name: "Time zone" }),
      "Asia/Tokyo",
    );
    expect(readTimeZonePreference()).toBe("Asia/Tokyo");
    await userEvent.click(continueButton());

    expect(await screen.findByRole("heading", { name: "Live testing is off" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Add an app target" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Skip" }));

    expect(screen.getByRole("link", { name: "Start a first sandbox run" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Finish setup" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Continue" })).toBeNull();
    expect(screen.getByRole("button", { name: /Live testing.*Skipped/ })).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: /Live testing.*Skipped/ }));
    await userEvent.click(continueButton());
    expect(screen.getByRole("button", { name: /Live testing.*Done/ })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Back" }));
    expect(
      screen.getByRole("heading", { level: 2, name: "5. Live testing (optional)" }),
    ).toBeInTheDocument();
  });

  it("setup_blocks_continue_when_the_database_needs_a_fix", async () => {
    renderWithApi(
      <SetupView />,
      healthyApi({
        "/runs": () => problemResponse(503, "Luigi can't use its database", "apply migrations"),
        "/version": () => problemResponse(500, "no version"),
        "/health": () => new Response("not a problem body", { status: 500 }),
      }),
    );
    expect(screen.getByText("Local mode")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("checkbox"));
    await userEvent.click(continueButton());
    expect(
      await screen.findByText("Luigi can't use its database. apply migrations."),
    ).toBeInTheDocument();
    expect(screen.getAllByText("Needs a fix")).toHaveLength(2);
    expect(continueButton()).toBeDisabled();
    expect(
      screen.getByText("The server and database checks must be ready to continue."),
    ).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Welcome and terms.*Done/ }));
    expect(
      screen.getByRole("heading", { level: 2, name: "1. Welcome and terms" }),
    ).toBeInTheDocument();
  });

  it("setup_live_step_reports_allowed_live_or_a_problem", async () => {
    const fakeApi = healthyApi({
      "/session": { ...sessionFixture, live: { ...sessionFixture.live, allow_live: true } },
    });
    renderWithApi(<SetupView />, fakeApi);
    await userEvent.click(screen.getByRole("checkbox"));
    await userEvent.click(continueButton());
    await waitFor(() => {
      expect(continueButton()).toBeEnabled();
    });
    await userEvent.click(continueButton());
    await userEvent.click(continueButton());
    await userEvent.click(continueButton());
    expect(await screen.findByText(/This server can plan live dry runs/)).toBeInTheDocument();
  });

  it("setup_live_step_shows_a_session_problem", async () => {
    renderWithApi(
      <SetupView />,
      healthyApi({ "/session": () => problemResponse(500, "session broken") }),
    );
    await userEvent.click(screen.getByRole("checkbox"));
    await userEvent.click(continueButton());
    await waitFor(() => {
      expect(continueButton()).toBeEnabled();
    });
    await userEvent.click(continueButton());
    await userEvent.click(continueButton());
    await userEvent.click(continueButton());
    expect(
      await screen.findByText("The server's live setting could not be read"),
    ).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(
      await screen.findByText("The server's live setting could not be read"),
    ).toBeInTheDocument();
  });

  it("setup_shows_checks_in_progress", async () => {
    const pending = () => new Promise<Response>(() => undefined);
    renderWithApi(<SetupView />, healthyApi({ "/runs": pending, "/health": pending }));
    await userEvent.click(screen.getByRole("checkbox"));
    await userEvent.click(continueButton());
    expect(screen.getAllByText("Checking…")).toHaveLength(2);
    expect(
      screen.getByText("The server and database checks must be ready to continue."),
    ).toBeInTheDocument();
  });
});
