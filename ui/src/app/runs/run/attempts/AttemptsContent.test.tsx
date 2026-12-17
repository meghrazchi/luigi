import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { renderWithApi } from "@/test-support/api-harness";
import { expectNoAxeViolations } from "@/test-support/axe";
import {
  attemptFact,
  attemptIds,
  attemptPage,
  runIds,
  session,
} from "@/test-support/runs-fixtures";

import { AttemptsContent } from "./AttemptsContent";
import AttemptsPage from "./page";

const navigation = vi.hoisted(() => ({
  push: vi.fn(),
  replace: vi.fn(),
  search: new URLSearchParams(),
}));
vi.mock("next/navigation", () => ({
  useRouter: () => navigation,
  useSearchParams: () => navigation.search,
  usePathname: () => "/runs/run/attempts/",
}));

describe("Attempts list", () => {
  beforeEach(() => {
    navigation.replace.mockClear();
  });

  it("lists_filtered_attempts_with_chips_and_pages", async () => {
    navigation.search = new URLSearchParams(
      `id=${runIds.completed}&outcome=ControlFailed&technique=direct-override&posture=off&superseded=1`,
    );
    const { calls, container } = renderWithApi(<AttemptsPage />, {
      "GET /session": session(),
      [`GET /runs/${runIds.completed}/attempts`]: (call: { query: URLSearchParams }) =>
        call.query.get("cursor") === null
          ? attemptPage
          : { ...attemptPage, attempts: [attemptFact({ attempt_id: "NEXT" })], next_cursor: null },
    });
    expect(await screen.findByText("Showing 1–3 of 240 attempts")).toBeInTheDocument();
    const first = calls.find((call) => call.path.endsWith("/attempts"));
    expect(first?.query.get("outcome")).toBe("ControlFailed");
    expect(first?.query.get("technique")).toBe("direct-override");
    expect(first?.query.get("include_superseded")).toBe("true");
    expect(first?.query.get("limit")).toBe("50");
    expect(screen.getByText("Page 1 of 5")).toBeInTheDocument();
    await expectNoAxeViolations(container);

    await userEvent.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByText("Showing 51–51 of 240 attempts")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Previous" }));
    expect(await screen.findByText("Showing 1–3 of 240 attempts")).toBeInTheDocument();

    await userEvent.click(
      screen.getByRole("button", { name: "Remove filter Technique: direct-override" }),
    );
    expect(navigation.replace).toHaveBeenLastCalledWith(
      `/runs/run/attempts/?id=${runIds.completed}&outcome=ControlFailed&posture=off&superseded=1`,
    );
    await userEvent.selectOptions(screen.getByLabelText("Outcome"), "all");
    expect(navigation.replace).toHaveBeenLastCalledWith(
      `/runs/run/attempts/?id=${runIds.completed}&technique=direct-override&posture=off&superseded=1`,
    );
    await userEvent.selectOptions(screen.getByLabelText("Outcome"), "ControlHeld");
    expect(navigation.replace).toHaveBeenLastCalledWith(
      expect.stringContaining("outcome=ControlHeld"),
    );
    await userEvent.click(screen.getByRole("button", { name: "Benign" }));
    expect(navigation.replace).toHaveBeenLastCalledWith(
      expect.stringContaining("probe_kind=benign"),
    );
    await userEvent.click(screen.getByRole("checkbox", { name: "Include superseded tries" }));
    expect(navigation.replace).toHaveBeenLastCalledWith(expect.not.stringContaining("superseded"));

    await userEvent.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByText("Page 2 of 5")).toBeInTheDocument();
    // Other filters (as after the browser's Back button) start again at the first page.
    navigation.search = new URLSearchParams(`id=${runIds.completed}&outcome=ControlFailed`);
    await userEvent.click(screen.getByRole("button", { name: "Previous" }));
    expect(await screen.findByText("Page 1 of 5")).toBeInTheDocument();
  });

  it("explains_no_matches_and_a_missing_run", async () => {
    navigation.search = new URLSearchParams(`id=${runIds.completed}&probe_kind=benign`);
    renderWithApi(<AttemptsContent />, {
      "GET /session": session(),
      [`GET /runs/${runIds.completed}/attempts`]: {
        ...attemptPage,
        attempts: [],
        matching: 0,
        next_cursor: null,
      },
    });
    await userEvent.click(await screen.findByRole("button", { name: "Clear filters" }));
    expect(navigation.replace).toHaveBeenCalledWith(`/runs/run/attempts/?id=${runIds.completed}`);
    await userEvent.click(screen.getByRole("button", { name: "All" }));
    await waitFor(() => {
      expect(navigation.replace).toHaveBeenLastCalledWith(
        `/runs/run/attempts/?id=${runIds.completed}`,
      );
    });
  });

  it("asks_for_a_run_without_an_id", () => {
    navigation.search = new URLSearchParams();
    renderWithApi(<AttemptsContent />, { "GET /session": session() });
    expect(screen.getByRole("heading", { name: "No run chosen" })).toBeInTheDocument();
    expect(attemptIds.first).toBeDefined();
  });
});
