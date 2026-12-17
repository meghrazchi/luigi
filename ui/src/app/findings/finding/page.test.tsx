import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { findingKeyOf } from "@/components/findings/finding-model";
import { fixtureFinding, fixturePlan, fixtureRunId } from "@/components/findings/findings-fixtures";
import { problemResponse, renderWithApi, requestedUrls } from "@/test-support/api-routes";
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
    expect(screen.getByRole("region", { name: "Triage" })).toHaveTextContent(/not tracked yet/);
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
