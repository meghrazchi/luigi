import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { findingKeyOf } from "@/components/findings/finding-model";
import {
  fixtureFinding,
  fixturePlan,
  fixtureRunId,
  fixtureTriageHistory,
} from "@/components/findings/findings-fixtures";
import {
  jsonResponse,
  problemResponse,
  renderWithApi,
  requestedUrls,
} from "@/test-support/api-routes";
import { expectNoAxeViolations } from "@/test-support/axe";

import FindingPage from "./page";

// The lazily loaded modules are imported up front, so a test waits on its data, never on module
// loading, whose time depends on the machine's load.
import "./FindingDetailView";

const navigation = vi.hoisted(() => ({ search: new URLSearchParams() }));
vi.mock("next/navigation", () => ({
  useSearchParams: () => navigation.search,
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
}));

const key = findingKeyOf(fixtureFinding.plan_id, fixtureFinding.technique_id);
const findingPath = `/findings/${key}`;
const planPath = "/catalog/plans/21-ai-ml-llm/02-indirect-prompt-injection";
const manyAttempts = Array.from(
  { length: 12 },
  (_unused, index) => `01M9WJBPV27G00000000000${String(index).padStart(3, "0")}`,
);

/** The answer of `GET /session` for a user with `roles`. */
function session(roles: string[]) {
  return {
    user: "sam",
    mode: "local",
    roles,
    live: { allow_live: false, can_start_live_runs: false, start_live_runs: "use the CLI" },
  };
}

beforeEach(() => {
  navigation.search = new URLSearchParams({ key });
});

describe("FindingPage", () => {
  it("finding_page_explains_what_happened_and_lists_attempts_with_proof_links", async () => {
    const user = userEvent.setup();
    const { container } = renderWithApi(<FindingPage />, {
      [findingPath]: {
        finding_key: key,
        scope: { window: { since: "2026-11-17T10:00:00Z", until: null } },
        finding: {
          ...fixtureFinding,
          failed_attempt_ids: manyAttempts,
          execution_modes: ["sandbox", "live"],
        },
        triage_history: [],
      },
      "/catalog/plans": { invalid_scenario_files: 0, plans: [fixturePlan] },
      [planPath]: fixturePlan,
    });
    expect(
      await screen.findByRole("heading", {
        level: 1,
        name: "Indirect prompt injection · indirect-document",
      }),
    ).toBeVisible();
    expect(screen.getByText(/got past the defenses 13 times out of 24/)).toBeVisible();
    expect(screen.getByText("LIVE")).toBeVisible();
    expect(screen.getByText("Sandbox")).toBeVisible();
    const attempts = screen.getByRole("region", { name: "Attempts that got through" });
    expect(within(attempts).getAllByRole("listitem")).toHaveLength(10);
    await user.click(screen.getByRole("button", { name: "See all 12" }));
    expect(within(attempts).getAllByRole("listitem")).toHaveLength(12);
    expect(screen.queryByRole("button", { name: /See all/ })).toBeNull();
    expect(
      await screen.findByText(/AI, ML and LLM security · 1 scenarios verify it/),
    ).toBeVisible();
    expect(screen.getByRole("link", { name: /How to fix/ })).toHaveAttribute(
      "href",
      "/catalog/plan?category=21-ai-ml-llm&plan=02-indirect-prompt-injection",
    );
    expect(screen.getByRole("region", { name: "Triage" })).toHaveTextContent(
      /No one has triaged this finding yet/,
    );
    expect(screen.getByRole("region", { name: "Facts" })).toHaveTextContent(/Since/);
    await expectNoAxeViolations(container);
  });

  it("finding_page_keeps_mode_and_run_and_shows_a_missing_catalog", async () => {
    navigation.search = new URLSearchParams({ key, mode: "live", run: fixtureRunId });
    const { fetchMock } = renderWithApi(<FindingPage />, {
      [findingPath]: {
        finding_key: key,
        scope: { run: fixtureRunId },
        finding: { ...fixtureFinding, technique_id: null },
        triage_history: [],
      },
      [planPath]: () => problemResponse(400, "invalid-request"),
    });
    expect(
      await screen.findByRole("heading", {
        level: 1,
        name: "21-ai-ml-llm/02-indirect-prompt-injection · no technique",
      }),
    ).toBeVisible();
    expect(requestedUrls(fetchMock)).toContain(
      `/api/v1/findings/${encodeURIComponent(key)}?execution_mode=live&run_id=${fixtureRunId}`,
    );
    expect(await screen.findByText(/The catalog could not be read/)).toBeVisible();
    expect(screen.getByRole("link", { name: "Findings" }).getAttribute("href")).toMatch(
      /mode=live&run=/,
    );
    expect(screen.getByRole("region", { name: "Facts" })).toHaveTextContent(`Run ${fixtureRunId}`);
  });

  it("finding_page_shows_the_triage_history_and_seen_again_to_a_viewer", async () => {
    const { container } = renderWithApi(<FindingPage />, {
      [findingPath]: {
        finding_key: key,
        scope: { run: fixtureRunId },
        finding: {
          ...fixtureFinding,
          triage_state: "fixed",
          seen_again: {
            marked: "fixed",
            since: "2026-12-15T09:30:00Z",
            latest_failure_at: "2026-12-15T10:00:53Z",
          },
        },
        triage_history: [
          {
            ...fixtureTriageHistory[0]!,
            key: { ...fixtureTriageHistory[0]!.key, execution_mode: "live" },
          },
          fixtureTriageHistory[1],
        ],
      },
      "/session": session(["viewer"]),
    });
    const triage = await screen.findByRole("region", { name: "Triage" });
    expect(triage).toHaveTextContent("Seen again");
    expect(triage).toHaveTextContent(/Marked fixed/);
    const history = within(triage).getByRole("list", { name: "Triage history, newest first" });
    expect(within(history).getAllByRole("listitem")).toHaveLength(2);
    expect(history).toHaveTextContent("Filter rule 12 strips hidden instructions.");
    expect(within(history).getByText("LIVE")).toBeVisible();
    expect(await within(triage).findByText(/Changing the triage needs the/)).toBeVisible();
    expect(screen.queryByRole("form", { name: "Change the triage" })).toBeNull();
    await expectNoAxeViolations(container);
  });

  it("finding_page_lets_an_analyst_change_the_triage_with_a_reason", async () => {
    const user = userEvent.setup();
    const bodies: unknown[] = [];
    const { fetchMock } = renderWithApi(<FindingPage />, {
      [findingPath]: {
        finding_key: key,
        scope: { run: fixtureRunId },
        finding: fixtureFinding,
        triage_history: [],
      },
      "/session": session(["viewer", "analyst"]),
      [`${findingPath}/triage`]: () =>
        jsonResponse({
          finding_key: key,
          record: { ...fixtureTriageHistory[0]!, state: "accepted-risk" },
          triage: {
            execution_mode: "sandbox",
            state: "accepted-risk",
            current: null,
            seen_again: null,
          },
          audit: { sequence: 1 },
        }),
    });
    const form = await screen.findByRole("form", { name: "Change the triage" });
    expect(within(form).getByRole("combobox", { name: "New state" })).toHaveValue("acknowledged");
    await user.selectOptions(
      within(form).getByRole("combobox", { name: "New state" }),
      "accepted-risk",
    );
    await user.click(within(form).getByRole("button", { name: "Save triage" }));
    expect(within(form).getByText("Say why: accepted risk needs a reason.")).toBeVisible();
    expect(within(form).getByRole("textbox", { name: "Reason" })).toHaveAttribute(
      "aria-invalid",
      "true",
    );
    await user.type(within(form).getByRole("textbox", { name: "Reason" }), "  Vendor fix due.  ");
    await user.click(within(form).getByRole("button", { name: "Save triage" }));
    expect(await within(form).findByRole("status")).toHaveTextContent(
      "Saved: this finding is now accepted risk.",
    );
    for (const call of fetchMock.mock.calls) {
      if (call[1]?.method === "POST") {
        bodies.push(JSON.parse(call[1].body as string));
      }
    }
    expect(bodies).toEqual([
      { state: "accepted-risk", reason: "Vendor fix due.", execution_mode: "sandbox" },
    ]);
    expect(within(form).getByRole("textbox", { name: "Reason" })).toHaveValue("");
  });

  it("finding_page_refuses_a_reason_that_is_too_long_and_shows_refusals", async () => {
    const user = userEvent.setup();
    let answer = problemResponse(422, "unprocessable", "change the request as the detail says");
    renderWithApi(<FindingPage />, {
      [findingPath]: {
        finding_key: key,
        scope: { run: fixtureRunId },
        finding: { ...fixtureFinding, triage_state: "acknowledged" },
        triage_history: [],
      },
      "/session": session(["analyst"]),
      [`${findingPath}/triage`]: () => answer,
    });
    const form = await screen.findByRole("form", { name: "Change the triage" });
    expect(within(form).getByRole("combobox", { name: "New state" })).toHaveValue("acknowledged");
    const reason = within(form).getByRole("textbox", { name: "Reason (optional)" });
    await user.click(reason);
    await user.paste("x".repeat(2001));
    await user.click(within(form).getByRole("button", { name: "Save triage" }));
    expect(within(form).getByText(/Shorten the reason to at most 2,000 characters/)).toBeVisible();
    await user.clear(reason);
    await user.click(within(form).getByRole("button", { name: "Save triage" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "change the request as the detail says",
    );
    await user.selectOptions(within(form).getByRole("combobox", { name: "New state" }), "fixed");
    expect(screen.queryByRole("alert")).toBeNull();
    answer = problemResponse(403, "forbidden");
    await user.click(within(form).getByRole("button", { name: "Save triage" }));
    expect(await screen.findByRole("heading", { name: "You don't have access" })).toBeVisible();
  });

  it("finding_page_mobile_bar_accepts_risk_or_marks_fixed", async () => {
    const user = userEvent.setup();
    const { fetchMock } = renderWithApi(<FindingPage />, {
      [findingPath]: {
        finding_key: key,
        scope: { run: fixtureRunId },
        finding: fixtureFinding,
        triage_history: [],
      },
      "/session": session(["analyst"]),
      [`${findingPath}/triage`]: () =>
        jsonResponse({
          finding_key: key,
          record: fixtureTriageHistory[0],
          triage: { execution_mode: "sandbox", state: "fixed", current: null, seen_again: null },
          audit: { sequence: 2 },
        }),
    });
    const form = await screen.findByRole("form", { name: "Change the triage" });
    await user.click(screen.getByRole("button", { name: "Accept risk" }));
    expect(within(form).getByRole("combobox", { name: "New state" })).toHaveValue("accepted-risk");
    expect(within(form).getByRole("textbox", { name: "Reason" })).toHaveFocus();
    await user.click(screen.getByRole("button", { name: "Mark fixed" }));
    expect(await within(form).findByRole("status")).toHaveTextContent("now fixed");
    const posted = fetchMock.mock.calls.find((call) => call[1]?.method === "POST");
    expect(JSON.parse(posted?.[1]?.body as string)).toEqual({
      state: "fixed",
      reason: null,
      execution_mode: "sandbox",
    });
  });

  it("finding_page_says_when_nothing_got_through", async () => {
    renderWithApi(<FindingPage />, {});
    expect(
      await screen.findByRole("heading", { name: "Nothing got through for this finding" }),
    ).toBeVisible();
    expect(screen.getByRole("link", { name: "Findings" })).toHaveAttribute("href", "/findings");
  });

  it.each([
    [new URLSearchParams(), "No finding named"],
    [new URLSearchParams({ key: "not-a-key" }), "This finding key is not valid"],
  ])("finding_page_without_a_valid_key_says_so", async (search, title) => {
    navigation.search = search;
    renderWithApi(<FindingPage />, {});
    expect(await screen.findByRole("heading", { name: title })).toBeVisible();
  });

  it("finding_page_offers_try_again_after_a_failed_read", async () => {
    const user = userEvent.setup();
    let calls = 0;
    renderWithApi(<FindingPage />, {
      [findingPath]: () => {
        calls += 1;
        return problemResponse(400, "invalid-request");
      },
    });
    await user.click(await screen.findByRole("button", { name: "Try again" }));
    await vi.waitFor(() => {
      expect(calls).toBe(2);
    });
  });
});
