import { screen } from "@testing-library/react";

import { renderWithApi, withStatus } from "@/test-support/api-harness";
import { expectNoAxeViolations } from "@/test-support/axe";
import {
  attemptDetail,
  attemptEvidence,
  attemptFact,
  attemptIds,
  forbiddenProblem,
  notFoundProblem,
  runIds,
  session,
} from "@/test-support/runs-fixtures";

import { AttemptContent } from "./AttemptContent";
import AttemptPage from "./page";

const navigation = vi.hoisted(() => ({ search: new URLSearchParams() }));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => navigation.search,
  usePathname: () => "/runs/attempt/",
}));

describe("Attempt detail", () => {
  it("shows_the_attempt_its_retry_chain_verdict_facts_and_transcript", async () => {
    navigation.search = new URLSearchParams(`id=${attemptIds.first}`);
    const { container } = renderWithApi(<AttemptPage />, {
      "GET /session": session(),
      [`GET /attempts/${attemptIds.first}`]: attemptDetail,
      [`GET /attempts/${attemptIds.first}/evidence`]: attemptEvidence,
    });
    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(attemptIds.first);
    expect(screen.getByText("2 retries in its chain")).toBeInTheDocument();
    expect(screen.getByText("1,184 / 312")).toBeInTheDocument();
    expect(screen.getByText(/Judge: rule · rule-judge-1 · confidence 1.00/)).toBeInTheDocument();
    expect(screen.getByText("No cost (sandbox)")).toBeInTheDocument();
    expect(screen.getByText("LLM07")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: runIds.completed })).toBeInTheDocument();
    expect(await screen.findByText("send_email")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Full evidence and event log →" })).toHaveAttribute(
      "href",
      `/findings/evidence?attempt=${attemptIds.first}`,
    );
    await expectNoAxeViolations(container);
  });

  it("an_unfinished_live_attempt_without_verdicts_and_a_hidden_transcript", async () => {
    navigation.search = new URLSearchParams(`id=${attemptIds.second}`);
    renderWithApi(<AttemptContent />, {
      "GET /session": session(["viewer"]),
      [`GET /attempts/${attemptIds.second}`]: {
        ...attemptDetail,
        attempt: attemptFact({
          attempt_id: attemptIds.second,
          outcome: null,
          superseded: true,
          execution_mode: "live",
          cost: 3100,
          technique_id: null,
          owasp_llm: [],
        }),
        retry_chain: [attemptDetail.retry_chain[0]!],
        verdicts: [],
      },
      [`GET /attempts/${attemptIds.second}/evidence`]: withStatus(403, forbiddenProblem),
    });
    expect(await screen.findByText("Unfinished")).toBeInTheDocument();
    expect(screen.getByText("Not retried")).toBeInTheDocument();
    expect(screen.getByText("No verdict was recorded yet.")).toBeInTheDocument();
    expect(screen.getByText("$0.0031")).toBeInTheDocument();
    expect(screen.getByText("none")).toBeInTheDocument();
    expect(screen.getByText("benign control")).toBeInTheDocument();
    expect(await screen.findByText("You don't have access")).toBeInTheDocument();
    expect(screen.getByText(/role to see full transcripts/)).toBeInTheDocument();
  });

  it("explains_a_missing_or_unknown_attempt", async () => {
    navigation.search = new URLSearchParams();
    const { unmount } = renderWithApi(<AttemptContent />, { "GET /session": session() });
    expect(screen.getByRole("heading", { name: "No attempt chosen" })).toBeInTheDocument();
    unmount();
    navigation.search = new URLSearchParams("id=NOPE");
    renderWithApi(<AttemptContent />, {
      "GET /session": session(),
      "GET /attempts/NOPE": withStatus(404, notFoundProblem),
    });
    expect(await screen.findByText("The attempt could not be read")).toBeInTheDocument();
  });
});
