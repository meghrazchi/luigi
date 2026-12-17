import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import {
  fixtureAttemptDetail,
  fixtureEvidence,
  fixtureFailedAttemptId,
} from "@/components/findings/findings-fixtures";
import { problemResponse, renderWithApi } from "@/test-support/api-routes";
import { expectNoAxeViolations } from "@/test-support/axe";

import EvidencePage from "./page";

// The lazily loaded modules are imported up front, so a test waits on its data, never on module
// loading, whose time depends on the machine's load.
import "./EvidenceView";

const navigation = vi.hoisted(() => ({ search: new URLSearchParams() }));
vi.mock("next/navigation", () => ({
  useSearchParams: () => navigation.search,
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
}));

const attemptPath = `/attempts/${fixtureFailedAttemptId}`;
const evidencePath = `/attempts/${fixtureFailedAttemptId}/evidence`;

beforeEach(() => {
  navigation.search = new URLSearchParams({ attempt: fixtureFailedAttemptId });
  Object.assign(URL, { createObjectURL: vi.fn(() => "blob:luigi/1"), revokeObjectURL: vi.fn() });
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
});

describe("EvidencePage", () => {
  it("evidence_page_lists_items_with_hashes_and_downloads_with_a_digest", async () => {
    const user = userEvent.setup();
    const { container } = renderWithApi(<EvidencePage />, {
      [attemptPath]: fixtureAttemptDetail,
      [evidencePath]: fixtureEvidence,
    });
    const captured = await screen.findByRole("region", { name: "Captured evidence" });
    expect(captured).toHaveTextContent("1 items · 11 stored events");
    expect(within(captured).getByRole("table")).toHaveTextContent("tool-call");
    expect(await screen.findByRole("link", { name: "Transcript" })).toHaveAttribute(
      "href",
      expect.stringContaining(`attempt=${fixtureFailedAttemptId}`),
    );
    expect(screen.getByText("Got through")).toBeVisible();
    expect(screen.getByRole("region", { name: "Signed bundles" })).toHaveTextContent(
      /not available/,
    );
    await expectNoAxeViolations(container);
    await user.click(screen.getByRole("button", { name: "Download evidence JSON" }));
    expect(await screen.findByText(/^SHA-256 of the file: [0-9a-f]{64}$/)).toBeVisible();
    expect(URL.createObjectURL).toHaveBeenCalledTimes(1);
  });

  it("evidence_page_without_items_or_outcome_says_so", async () => {
    renderWithApi(<EvidencePage />, {
      [attemptPath]: {
        ...fixtureAttemptDetail,
        attempt: { ...fixtureAttemptDetail.attempt, outcome: null },
      },
      [evidencePath]: { ...fixtureEvidence, events: fixtureEvidence.events.slice(0, 2) },
    });
    expect(await screen.findByRole("heading", { name: "No evidence items" })).toBeVisible();
    expect(await screen.findByRole("link", { name: "Transcript" })).toBeVisible();
    expect(screen.queryByText("Got through")).toBeNull();
  });

  it("evidence_page_names_the_analyst_role", async () => {
    renderWithApi(<EvidencePage />, { [evidencePath]: () => problemResponse(403, "forbidden") });
    expect(await screen.findByText("analyst")).toBeVisible();
  });

  it("evidence_page_without_an_attempt_says_how_to_open_one", async () => {
    navigation.search = new URLSearchParams();
    renderWithApi(<EvidencePage />, {});
    expect(await screen.findByRole("heading", { name: "No attempt named" })).toBeVisible();
  });

  it("evidence_page_offers_try_again_after_a_failed_read", async () => {
    const user = userEvent.setup();
    let calls = 0;
    renderWithApi(<EvidencePage />, {
      [evidencePath]: () => {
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
