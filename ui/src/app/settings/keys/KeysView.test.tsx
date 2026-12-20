import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import {
  createFakeApi,
  problemResponse,
  renderWithApi,
  sessionFixture,
} from "@/test-support/settings-area-api";

import { KeysView } from "./KeysView";

describe("Keys, MCP and retention page", () => {
  it("keys_page_shows_guidance_and_the_real_api_live_setting", async () => {
    const { container } = renderWithApi(
      <KeysView />,
      createFakeApi({ "/session": sessionFixture }),
    );
    expect(
      screen.getByRole("heading", { level: 1, name: "Keys, MCP and retention" }),
    ).toBeInTheDocument();
    expect(screen.getByText("luigi init --evidence-key")).toBeInTheDocument();
    expect(screen.getAllByText("Not shown by the API")).toHaveLength(2);
    expect(await screen.findByText("Off (default)")).toBeInTheDocument();
    expect(screen.getByText(/This version has no retention setting/)).toBeInTheDocument();
    await expectNoAxeViolations(container);
  });

  it("keys_page_shows_live_on_when_the_server_allows_it", async () => {
    renderWithApi(
      <KeysView />,
      createFakeApi({
        "/session": { ...sessionFixture, live: { ...sessionFixture.live, allow_live: true } },
      }),
    );
    expect(await screen.findByText(/On: live dry runs and target checks/)).toBeInTheDocument();
  });

  it("keys_page_session_error_retries", async () => {
    const fakeApi = createFakeApi({ "/session": () => problemResponse(500, "broken") });
    renderWithApi(<KeysView />, fakeApi);
    await userEvent.click(await screen.findByRole("button", { name: "Try again" }));
    expect(fakeApi).toHaveBeenCalledTimes(2);
  });
});
