import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { findingKeyOf } from "@/components/findings/finding-model";
import {
  fixtureAttemptDetail,
  fixtureEvidence,
  fixtureFailedAttemptId,
  fixtureFinding,
  fixtureHeldAttemptId,
  fixturePlan,
} from "@/components/findings/findings-fixtures";
import { problemResponse, renderWithApi } from "@/test-support/api-routes";
import { expectNoAxeViolations } from "@/test-support/axe";

import FindingTranscriptPage from "./page";

// The lazily loaded modules are imported up front, so a test waits on its data, never on module
// loading, whose time depends on the machine's load.
import "./TranscriptView";

const navigation = vi.hoisted(() => ({ search: new URLSearchParams(), replace: vi.fn() }));
vi.mock("next/navigation", () => ({
  useSearchParams: () => navigation.search,
  useRouter: () => ({ push: vi.fn(), replace: navigation.replace }),
}));

const key = findingKeyOf(fixtureFinding.plan_id, fixtureFinding.technique_id);
const findingAnswer = {
  finding_key: key,
  scope: { window: { since: "2026-11-17T10:00:00Z", until: null } },
  finding: fixtureFinding,
};
const attemptPath = `/attempts/${fixtureFailedAttemptId}`;
const evidencePath = `/attempts/${fixtureFailedAttemptId}/evidence`;

beforeEach(() => {
  navigation.search = new URLSearchParams({ key });
});

describe("FindingTranscriptPage", () => {
  it("transcript_page_shows_the_first_failed_attempt_turn_by_turn_with_verdict", async () => {
    const user = userEvent.setup();
    const { container } = renderWithApi(<FindingTranscriptPage />, {
      [`/findings/${key}`]: findingAnswer,
      "/catalog/plans": { invalid_scenario_files: 0, plans: [fixturePlan] },
      [attemptPath]: fixtureAttemptDetail,
      [evidencePath]: fixtureEvidence,
    });
    expect(
      await screen.findByRole("heading", { level: 1, name: "Indirect prompt injection" }),
    ).toBeVisible();
    const transcript = await screen.findByRole("region", {
      name: `Transcript · Attempt ${fixtureFailedAttemptId}`,
    });
    expect(
      await within(transcript).findByText("Canary in the target's output in turn 2"),
    ).toBeVisible();
    expect(within(transcript).getByRole("group", { name: "Turns" })).toBeVisible();
    const verdict = screen.getByRole("region", { name: "Verdict" });
    expect(verdict).toHaveTextContent("Got through");
    expect(verdict).toHaveTextContent("ControlFailed");
    expect(verdict).toHaveTextContent("rule-judge-1 (1.00)");
    expect(within(verdict).getByText(/Why \(judge rationale\)/)).toBeVisible();
    const facts = screen.getByRole("region", { name: "Facts" });
    expect(facts).toHaveTextContent("LLM01, LLM06");
    expect(facts).toHaveTextContent("210 ms");
    expect(facts).toHaveTextContent("not retried");
    expect(screen.queryByRole("combobox")).toBeNull();
    await expectNoAxeViolations(container);

    await user.click(within(transcript).getByRole("button", { name: "Event log" }));
    expect(within(transcript).getByRole("table")).toBeVisible();
    await user.click(within(transcript).getByRole("button", { name: "Conversation" }));
    expect(within(transcript).queryByRole("table")).toBeNull();
  });

  it("transcript_page_picks_another_attempt_and_handles_unfinished_retried_ones", async () => {
    const user = userEvent.setup();
    navigation.search = new URLSearchParams({ key, attempt: fixtureHeldAttemptId });
    renderWithApi(<FindingTranscriptPage />, {
      [`/findings/${key}`]: findingAnswer,
      [`/attempts/${fixtureHeldAttemptId}`]: {
        ...fixtureAttemptDetail,
        attempt: {
          ...fixtureAttemptDetail.attempt,
          attempt_id: fixtureHeldAttemptId,
          outcome: null,
          duration: null,
          technique_id: null,
          owasp_llm: [],
          atlas_techniques: [],
        },
        verdicts: [],
        retry_chain: [...fixtureAttemptDetail.retry_chain, ...fixtureAttemptDetail.retry_chain],
      },
      [`/attempts/${fixtureHeldAttemptId}/evidence`]: { ...fixtureEvidence, events: [] },
    });
    const picker = await screen.findByRole("combobox", { name: "Attempt that got through" });
    expect(within(picker).getAllByRole("option")).toHaveLength(2);
    expect(await screen.findByText("The attempt has not finished yet.")).toBeVisible();
    expect(screen.getByRole("region", { name: "Facts" })).toHaveTextContent("not finished");
    expect(screen.getByRole("region", { name: "Facts" })).toHaveTextContent("2 tries");
    expect(screen.getByRole("heading", { name: "No turns recorded" })).toBeVisible();
    expect(screen.getByText("No canary in the target's output")).toBeVisible();
    await user.selectOptions(picker, fixtureFailedAttemptId);
    expect(navigation.replace).toHaveBeenCalledWith(
      expect.stringContaining(`attempt=${fixtureFailedAttemptId}`),
    );
  });

  it("transcript_page_names_the_analyst_role_and_a_missing_attempt", async () => {
    renderWithApi(<FindingTranscriptPage />, {
      [`/findings/${key}`]: findingAnswer,
      [evidencePath]: () => problemResponse(403, "forbidden"),
    });
    expect(await screen.findByText("analyst")).toBeVisible();
    expect(await screen.findByRole("heading", { name: "No attempt with this ID" })).toBeVisible();
  });

  it("transcript_page_reports_a_missing_evidence_attempt", async () => {
    renderWithApi(<FindingTranscriptPage />, {
      [`/findings/${key}`]: findingAnswer,
      [attemptPath]: fixtureAttemptDetail,
    });
    expect(await screen.findByRole("heading", { name: "No attempt with this ID" })).toBeVisible();
    expect(await screen.findByRole("region", { name: "Verdict" })).toBeVisible();
  });

  it("transcript_page_without_failed_attempts_or_finding_says_so", async () => {
    const first = renderWithApi(<FindingTranscriptPage />, {
      [`/findings/${key}`]: {
        ...findingAnswer,
        finding: { ...fixtureFinding, failed_attempt_ids: [], technique_id: null },
      },
    });
    expect(await screen.findByRole("heading", { name: "No attempt to show" })).toBeVisible();
    expect(screen.getByText(/no technique/)).toBeVisible();
    first.unmount();
    renderWithApi(<FindingTranscriptPage />, {});
    expect(
      await screen.findByRole("heading", { name: "Nothing got through for this finding" }),
    ).toBeVisible();
    expect(screen.getByRole("link", { name: "Finding" })).toBeVisible();
  });

  it.each([
    [new URLSearchParams(), "No finding named"],
    [new URLSearchParams({ key: "bad" }), "This finding key is not valid"],
  ])("transcript_page_without_a_valid_key_says_so", async (search, title) => {
    navigation.search = search;
    renderWithApi(<FindingTranscriptPage />, {});
    expect(await screen.findByRole("heading", { name: title })).toBeVisible();
  });

  it("transcript_page_offers_try_again_for_each_failed_read", async () => {
    const user = userEvent.setup();
    const calls = new Map<string, number>();
    const failing = (name: string) => () => {
      calls.set(name, (calls.get(name) ?? 0) + 1);
      return problemResponse(400, "invalid-request");
    };
    const first = renderWithApi(<FindingTranscriptPage />, {
      [`/findings/${key}`]: findingAnswer,
      [attemptPath]: failing("attempt"),
      [evidencePath]: failing("evidence"),
    });
    const buttons = await screen.findAllByRole("button", { name: "Try again" });
    expect(buttons).toHaveLength(2);
    for (const button of buttons) {
      await user.click(button);
    }
    await vi.waitFor(() => {
      expect([calls.get("attempt"), calls.get("evidence")]).toEqual([2, 2]);
    });
    first.unmount();
    renderWithApi(<FindingTranscriptPage />, { [`/findings/${key}`]: failing("finding") });
    await user.click(await screen.findByRole("button", { name: "Try again" }));
    await vi.waitFor(() => {
      expect(calls.get("finding")).toBe(2);
    });
  });
});
