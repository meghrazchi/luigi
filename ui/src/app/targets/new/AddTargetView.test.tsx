import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import { enterText } from "@/test-support/enter-text";
import { conflictProblem, sessionLiveAllowed } from "@/test-support/catalog-targets/fixtures";
import { renderPageWithApi } from "@/test-support/catalog-targets/render-page";

import { AddTargetView } from "./AddTargetView";

const navigation = vi.hoisted(() => ({ push: vi.fn() }));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: navigation.push }),
}));

async function fillForm() {
  await enterText(screen.getByLabelText(/Target ID/), "support-bot-staging");
  await enterText(screen.getByLabelText("Endpoint URL"), "https://bot.example.com/chat");
  await enterText(screen.getByLabelText("Model"), "small");
  await enterText(screen.getByLabelText(/Credential reference/), "env:BOT_TOKEN");
}

describe("Add app target page", () => {
  it("add_target_writes_the_configuration_and_shows_next_steps", async () => {
    const { container, calls } = renderPageWithApi(<AddTargetView />, {
      "GET /session": { body: sessionLiveAllowed },
      "POST /targets": {
        status: 201,
        body: {
          target_id: "support-bot-staging",
          path: "/home/sam/.config/luigi/targets/support-bot-staging.toml",
          next_steps: ["plant canaries", "check it"],
        },
      },
    });
    expect(screen.getByRole("heading", { level: 1, name: "Add app target" })).toBeInTheDocument();
    await expectNoAxeViolations(container);
    await fillForm();
    await userEvent.click(screen.getByRole("button", { name: "Save target" }));
    expect(await screen.findByRole("heading", { name: "Target saved" })).toBeInTheDocument();
    expect(screen.getByText("plant canaries")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Check it now" })).toBeInTheDocument();
    expect(calls.find((call) => call.key === "POST /targets")?.body).toMatchObject({
      target_id: "support-bot-staging",
      credential_ref: "env:BOT_TOKEN",
    });
  });

  it("add_target_shows_the_problem_and_cancel_goes_back", async () => {
    renderPageWithApi(<AddTargetView />, {
      "POST /targets": { status: 409, body: conflictProblem },
    });
    await fillForm();
    await userEvent.click(screen.getByRole("button", { name: "Save target" }));
    expect(
      await screen.findByRole("heading", { name: "The target was not saved" }),
    ).toBeInTheDocument();
    expect(screen.getByText(/tick Replace the existing configuration/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(navigation.push).toHaveBeenCalledWith("/targets/");
  });
});
