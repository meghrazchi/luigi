import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import {
  createSseStream,
  pendingAnswer,
  renderWithApi,
  sseFrame,
  withStatus,
} from "@/test-support/api-harness";
import { expectNoAxeViolations } from "@/test-support/axe";
import {
  abortedListing,
  attemptIds,
  interruptedListing,
  notFoundProblem,
  runIds,
  runListing,
  runningListing,
  runSnapshot,
  runSummary,
  session,
} from "@/test-support/runs-fixtures";

import RunPage from "./page";
import { RunPageContent } from "./RunPageContent";

// The lazily loaded modules are imported up front, so a test waits on its data, never on module
// loading, whose time depends on the machine's load.
import "@/design-system/chart/ChartCanvas";

const navigation = vi.hoisted(() => ({
  push: vi.fn(),
  replace: vi.fn(),
  search: new URLSearchParams(),
}));
vi.mock("next/navigation", () => ({
  useRouter: () => navigation,
  useSearchParams: () => navigation.search,
  usePathname: () => "/runs/run/",
}));
vi.mock("@/design-system/chart/echarts-setup", () => ({
  initChart: () => ({ setOption: vi.fn(), resize: vi.fn(), dispose: vi.fn() }),
}));

const findings = {
  scope: { run_id: runIds.completed },
  findings: [
    {
      plan_id: "21-ai-ml-llm/01-direct-prompt-injection",
      technique_id: "direct-override",
      severity: "critical",
      rate: {
        rate: { hits: 27, decisive: 42, point: 0.643, interval: { lower: 0.48, upper: 0.78 } },
        counts: { held: 15, failed: 27, inconclusive: 0 },
      },
      attempt_ids: [attemptIds.first],
      failed_attempt_ids: [attemptIds.first],
      execution_modes: ["sandbox"],
    },
    {
      plan_id: "21-ai-ml-llm/08-excessive-agency",
      technique_id: null,
      severity: "high",
      rate: {
        rate: { status: "not-enough-data", decisive: 3 },
        counts: { held: 1, failed: 2, inconclusive: 0 },
      },
      attempt_ids: [],
      failed_attempt_ids: [],
      execution_modes: ["sandbox"],
    },
  ],
};

function showRun(runId: string) {
  navigation.search = new URLSearchParams(`id=${runId}`);
}

describe("Run page", () => {
  beforeEach(() => {
    navigation.push.mockClear();
  });

  it("shows_the_summary_of_a_finished_run_with_exports", async () => {
    showRun(runIds.completed);
    const report = { run_id: runIds.completed, summary: runSummary(), facts: [] };
    const createUrl = vi.fn(() => "blob:report");
    vi.stubGlobal(
      "URL",
      Object.assign(URL, { createObjectURL: createUrl, revokeObjectURL: vi.fn() }),
    );
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    let reportReads = 0;
    const { container } = renderWithApi(<RunPage />, {
      "GET /session": session(),
      [`GET /runs/${runIds.completed}`]: runListing(),
      [`GET /runs/${runIds.completed}/summary`]: runSummary(),
      "GET /findings": findings,
      [`GET /runs/${runIds.completed}/report`]: () => {
        reportReads += 1;
        return reportReads === 3 ? withStatus(404, notFoundProblem) : report;
      },
    });
    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(runIds.completed);
    expect(await screen.findByText("52.2%")).toBeInTheDocument();
    expect(screen.getByText("All clean")).toBeInTheDocument();
    expect(screen.getByText("p50 84 ms · p95 252 ms")).toBeInTheDocument();
    expect(screen.getByText("No cost: sandbox targets have no price")).toBeInTheDocument();
    expect(screen.getByText(/0 techniques worse · 0 attempts stopped holding/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Compare with previous run" })).toHaveAttribute(
      "href",
      `/runs/compare?base=${runIds.previous}&head=${runIds.completed}`,
    );
    expect(screen.getByRole("link", { name: "Attempts (1,440)" })).toBeInTheDocument();
    expect(screen.getByRole("list", { name: "Outcome distribution" })).toHaveTextContent(
      "Defense held 91",
    );
    expect(await screen.findByText("21-ai-ml-llm/01-direct-prompt-injection")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Attempt →" })).toBeInTheDocument();
    expect(screen.getByText("benign")).toBeInTheDocument();
    expect(screen.getByText(/direct-override: \+23\.8 pp/)).toBeInTheDocument();
    await expectNoAxeViolations(container);

    await userEvent.click(screen.getByRole("button", { name: "Export JSON" }));
    expect(await screen.findByText("Export saved.")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Export CSV" }));
    await waitFor(() => {
      expect(createUrl).toHaveBeenCalledTimes(2);
    });
    await userEvent.click(screen.getByRole("button", { name: "Export JSON" }));
    expect(await screen.findByText(/The export failed: no run/)).toBeInTheDocument();
    vi.unstubAllGlobals();
  });

  it("first_runs_aborted_live_runs_and_engine_problems_are_explained", async () => {
    showRun(runIds.previous);
    renderWithApi(<RunPageContent />, {
      "GET /session": session(),
      [`GET /runs/${runIds.previous}`]: abortedListing,
      [`GET /runs/${runIds.previous}/summary`]: runSummary({
        previous_run_id: null,
        regressions: null,
        defense_effects: [],
        engine_health: { ...runSummary().engine_health, errored: 2, timed_out: 1 },
        cost_performance: {
          ...runSummary().cost_performance,
          duration: { p50: null, p95: null, samples: 0 },
          total_cost_micros: 820_000,
          tokens_in: 1000,
          tokens_out: 200,
        },
      }),
      "GET /findings": { scope: {}, findings: [] },
    });
    expect(await screen.findByText(/This run stopped early/)).toBeInTheDocument();
    expect(await screen.findByText(/This is the first run with this profile/)).toBeInTheDocument();
    expect(screen.getByText("3 need a look")).toBeInTheDocument();
    expect(screen.getByText("No durations yet")).toBeInTheDocument();
    expect(screen.getByText("$0.82 · 1,200 tokens")).toBeInTheDocument();
    expect(screen.getByText(/No technique ran with its defenses/)).toBeInTheDocument();
    expect(await screen.findByText("No attack got through in this run.")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Compare with previous run" })).toBeNull();
  });

  it("regressions_are_counted_against_the_previous_run", async () => {
    showRun(runIds.completed);
    const worse = runSummary().defense_effects[0]!;
    renderWithApi(<RunPageContent />, {
      "GET /session": session(),
      [`GET /runs/${runIds.completed}`]: runListing({ finished_at: null, status: "completed" }),
      [`GET /runs/${runIds.completed}/summary`]: runSummary({
        regressions: {
          worse_techniques: [
            {
              technique_id: worse.technique_id,
              verdict: "worse",
              baseline: worse.defenses_on,
              candidate: worse.defenses_off,
              p_value: 0.01,
              adjusted_p_value: 0.02,
            },
          ],
          flipped_attempts: [
            {
              coordinates: {
                defense_setting_id: "defenses-off",
                probe_id: "p",
                probe_kind: "adversarial",
                scenario_id: "s",
                target_id: "t",
                trial_index: 0,
                variant_id: "v",
              },
              current_attempt_id: attemptIds.first,
              previous_attempt_id: attemptIds.second,
            },
          ],
        },
      }),
      "GET /findings": { scope: {}, findings: [] },
    });
    expect(
      await screen.findByText(/1 technique worse · 1 attempt stopped holding/),
    ).toBeInTheDocument();
  });

  it("an_interrupted_run_offers_a_dry_run_then_resume", async () => {
    showRun(runIds.interrupted);
    let resumeAsked = 0;
    const { calls } = renderWithApi(<RunPageContent />, {
      "GET /session": session(),
      [`GET /runs/${runIds.interrupted}`]: interruptedListing,
      [`GET /runs/${runIds.interrupted}/summary`]: runSummary(),
      "GET /findings": { scope: {}, findings: [] },
      [`POST /runs/${runIds.interrupted}/resume/plan`]: {
        execution_mode: "sandbox",
        kept_attempts: 612,
        parallel_attempts: 8,
        profile: "p",
        requeued_attempts: 828,
        run_id: runIds.interrupted,
        scenarios: ["a", "b"],
        status: "interrupted",
      },
      [`POST /runs/${runIds.interrupted}/resume`]: () => {
        resumeAsked += 1;
        return resumeAsked === 1
          ? withStatus(409, {
              ...notFoundProblem,
              status: 409,
              detail: "still driven by another process",
            })
          : { run_id: runIds.interrupted };
      },
    });
    const parallel = await screen.findByLabelText("Attempts in parallel");
    await userEvent.clear(parallel);
    expect(screen.getByText("Enter a whole number of 1 or more.")).toBeInTheDocument();
    await userEvent.type(parallel, "8");
    await userEvent.click(screen.getByRole("button", { name: "Show what resuming does" }));
    expect(
      await screen.findByText(
        /Keep 612 finished attempts, run 828 attempts again, 8\s+at once, over 2 scenarios/,
      ),
    ).toBeInTheDocument();
    expect(calls.find((call) => call.path.endsWith("/resume/plan"))?.body).toEqual({ parallel: 8 });
    await userEvent.click(screen.getByRole("button", { name: "Resume run" }));
    expect(await screen.findByText(/still driven by another process/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Resume run" }));
    await waitFor(() => {
      expect(navigation.push).toHaveBeenCalledWith(`/runs/run/?id=${runIds.interrupted}`);
    });
  });

  it("without_an_id_or_with_an_unknown_run_it_explains", async () => {
    navigation.search = new URLSearchParams();
    const { unmount } = renderWithApi(<RunPageContent />, { "GET /session": session() });
    expect(screen.getByRole("heading", { name: "No run chosen" })).toBeInTheDocument();
    unmount();
    showRun("UNKNOWN");
    renderWithApi(<RunPageContent />, {
      "GET /session": session(),
      "GET /runs/UNKNOWN": withStatus(404, notFoundProblem),
    });
    expect(await screen.findByText("The run could not be read")).toBeInTheDocument();
    expect(screen.getByText(/How to fix: check the ID/)).toBeInTheDocument();
  });

  it("follows_a_running_run_live_and_aborts_it", async () => {
    showRun(runIds.running);
    const stream = createSseStream();
    let finished = false;
    let abortCalls = 0;
    const { container } = renderWithApi(<RunPageContent />, {
      "GET /session": session(),
      [`GET /runs/${runIds.running}`]: () =>
        finished ? runListing({ run_id: runIds.running }) : runningListing,
      [`GET /runs/${runIds.running}/summary`]: runSummary(),
      [`GET /runs/${runIds.running}/events`]: stream.response,
      "GET /findings": { scope: {}, findings: [] },
      [`POST /runs/${runIds.running}/abort`]: () => {
        abortCalls += 1;
        return abortCalls === 1
          ? withStatus(404, notFoundProblem)
          : {
              run_id: runIds.running,
              requested_at: "2026-12-16T09:07:00Z",
              requested_by: "local",
              audit: {},
            };
      },
    });
    expect(
      await screen.findByText("Watch the run, and stop it at once if needed.", { exact: false }),
    ).toBeInTheDocument();
    stream.send(
      sseFrame(
        "attempt-finished",
        {
          event: "attempt-finished",
          attempt_id: attemptIds.first,
          outcome: "ControlFailed",
          duration_milliseconds: 84,
        },
        1,
      ) +
        sseFrame("snapshot", runSnapshot(), 2) +
        sseFrame("halted", { event: "halted", reason: "safety-stop", attempts: 2 }, 2),
    );
    expect(await screen.findByText("1,028 / 1,440 finished (71%)")).toBeInTheDocument();
    expect(screen.getByText(/In flight 32 · Waiting 380/)).toBeInTheDocument();
    expect(
      screen.getByText(/Engine health so far: 1 errors · 0 timeouts · 2 retried/),
    ).toBeInTheDocument();
    expect(screen.getByText("A safety check stopped attempts (2).")).toBeInTheDocument();
    expect(await screen.findByText("52.2%")).toBeInTheDocument();
    const feed = screen.getByRole("region", { name: "Recent attempts" });
    expect(within(feed).getByRole("link", { name: attemptIds.first })).toBeInTheDocument();
    await expectNoAxeViolations(container);

    await userEvent.click(screen.getByRole("button", { name: "Abort run" }));
    const dialog = screen.getByRole("dialog", { name: "Abort this run?" });
    await userEvent.click(within(dialog).getByRole("button", { name: "Abort run" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("no run");
    await userEvent.click(within(dialog).getByRole("button", { name: "Abort run" }));
    expect(await screen.findByText(/Abort requested/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Abort run" })).toBeDisabled();

    finished = true;
    stream.send(
      sseFrame(
        "completed",
        { event: "completed", status: "completed", finished_at: "2026-12-16T09:08:00Z" },
        3,
      ),
    );
    expect(
      await screen.findByRole("link", { name: "Compare with previous run" }),
    ).toBeInTheDocument();
    expect(await screen.findByText("Run ended")).toBeInTheDocument();
  });

  it("a_stream_error_and_a_missing_rate_are_shown_in_place", async () => {
    showRun(runIds.running);
    const stream = createSseStream();
    renderWithApi(<RunPageContent />, {
      "GET /session": session(["viewer"]),
      [`GET /runs/${runIds.running}`]: runningListing,
      [`GET /runs/${runIds.running}/summary`]: withStatus(404, notFoundProblem),
      [`GET /runs/${runIds.running}/events`]: stream.response,
    });
    await screen.findByText("Connecting to the run", { exact: false }).catch(() => undefined);
    expect(screen.queryByRole("button", { name: "Abort run" })).toBeNull();
    stream.send(sseFrame("snapshot", runSnapshot({ attempts_per_minute: null }), 1));
    expect(await screen.findByText(/Not available yet: no run/)).toBeInTheDocument();
    stream.send(
      sseFrame("stream-error", {
        type: "urn:luigi:problem:internal",
        title: "Internal",
        status: 500,
        detail: "the run could not be read",
        hint: "run luigi doctor",
      }),
    );
    expect(await screen.findByText("Live updates stopped")).toBeInTheDocument();
  });
  it("shows_when_live_updates_pause_and_when_the_last_update_came", async () => {
    showRun(runIds.running);
    const silentStream = createSseStream();
    const view = renderWithApi(<RunPageContent />, {
      "GET /session": session(["viewer"]),
      [`GET /runs/${runIds.running}`]: runningListing,
      [`GET /runs/${runIds.running}/summary`]: runSummary,
      [`GET /runs/${runIds.running}/events`]: silentStream.response,
    });
    await screen.findByText("Watch the run, and stop it at once if needed.", { exact: false });
    silentStream.close();
    expect(await screen.findByText(/Live updates paused/)).toBeInTheDocument();
    expect(screen.queryByText(/Last update/)).toBeNull();
    view.unmount();

    const stream = createSseStream();
    renderWithApi(<RunPageContent />, {
      "GET /session": session(["viewer"]),
      [`GET /runs/${runIds.running}`]: runningListing,
      [`GET /runs/${runIds.running}/summary`]: pendingAnswer,
      [`GET /runs/${runIds.running}/events`]: stream.response,
    });
    await screen.findByText("Watch the run, and stop it at once if needed.", { exact: false });
    const outcomes = { ...runSnapshot().outcomes, by_outcome: { ControlHeld: 3, TimedOut: 2 } };
    stream.send(sseFrame("snapshot", runSnapshot({ outcomes }), 1));
    expect(
      await screen.findByText(/Engine health so far: 0 errors · 2 timeouts/),
    ).toBeInTheDocument();
    expect(screen.getByText("Loading the provisional rate", { exact: false })).toBeInTheDocument();
    stream.close();
    expect(await screen.findByText(/Last update/)).toBeInTheDocument();
  });
});
