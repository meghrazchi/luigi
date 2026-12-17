import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { readTimeZonePreference } from "@/components/local-time/time-zone-preference";
import { readSessionToken } from "@/data/api-session/session-token";
import { expectNoAxeViolations } from "@/test-support/axe";
import {
  createFakeApi,
  problemResponse,
  renderWithApi,
  sessionFixture,
  versionFixture,
  requestedUrls,
} from "@/test-support/settings-area-api";

import { SettingsView } from "./SettingsView";

afterEach(() => {
  window.localStorage.clear();
});

describe("Settings page", () => {
  it("settings_shows_session_roles_version_and_safe_default", async () => {
    const { container } = renderWithApi(
      <SettingsView />,
      createFakeApi({ "/session": sessionFixture, "/version": versionFixture }),
    );
    expect(screen.getByRole("heading", { level: 1, name: "Settings" })).toBeInTheDocument();
    expect(await screen.findByText("sam")).toBeInTheDocument();
    expect(screen.getByText("Local mode · one user on this machine")).toBeInTheDocument();
    expect(
      within(screen.getByRole("list", { name: "Roles" })).getAllByRole("listitem"),
    ).toHaveLength(6);
    expect(screen.getByText("Safe default")).toBeInTheDocument();
    expect(screen.getByText("Off ([api] allow_live = false)")).toBeInTheDocument();
    expect(await screen.findByText("Luigi 0.7.0 · API v1")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Audit log/ })).toBeInTheDocument();
    await expectNoAxeViolations(container);
  });

  it("settings_time_zone_is_saved_in_this_browser", async () => {
    renderWithApi(
      <SettingsView />,
      createFakeApi({ "/session": sessionFixture, "/version": versionFixture }),
    );
    await userEvent.selectOptions(
      screen.getByRole("combobox", { name: "Time zone" }),
      "Asia/Tokyo",
    );
    expect(readTimeZonePreference()).toBe("Asia/Tokyo");
    expect(screen.getByRole("combobox", { name: "Time zone" })).toHaveValue("Asia/Tokyo");
  });

  it("settings_sign_out_forgets_the_token", async () => {
    renderWithApi(
      <SettingsView />,
      createFakeApi({ "/session": sessionFixture, "/version": versionFixture }),
    );
    expect(readSessionToken()).toBe("test-token");
    await userEvent.click(screen.getByRole("button", { name: "Sign out" }));
    expect(readSessionToken()).toBeNull();
  });

  it("settings_live_allowed_other_mode_and_missing_version", async () => {
    renderWithApi(
      <SettingsView />,
      createFakeApi({
        "/session": {
          ...sessionFixture,
          mode: "team",
          user: " ",
          live: { ...sessionFixture.live, allow_live: true },
        },
        "/version": () => problemResponse(500, "broken"),
      }),
    );
    expect(await screen.findByText("Mode: team")).toBeInTheDocument();
    expect(screen.getByText("?")).toBeInTheDocument();
    expect(screen.getByText(/Live dry runs and target checks allowed/)).toBeInTheDocument();
    expect(await screen.findByText("Not available")).toBeInTheDocument();
  });

  it("settings_shows_loading_version_while_it_comes", async () => {
    renderWithApi(
      <SettingsView />,
      createFakeApi({
        "/session": sessionFixture,
        "/version": () => new Promise<Response>(() => undefined),
      }),
    );
    expect(await screen.findByText("Loading…")).toBeInTheDocument();
  });

  it("settings_session_error_offers_try_again", async () => {
    const fakeApi = createFakeApi({
      "/session": () => problemResponse(503, "the database is not ready", "wait for it"),
      "/version": versionFixture,
    });
    renderWithApi(<SettingsView />, fakeApi);
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Your session could not be read");
    expect(alert).toHaveTextContent("How to fix: wait for it");
    await userEvent.click(within(alert).getByRole("button", { name: "Try again" }));
    await waitFor(() => {
      expect(requestedUrls(fakeApi).filter((url) => url.includes("/session"))).toHaveLength(2);
    });
  });
});
