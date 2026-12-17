import type { BrowserContext, Page } from "@playwright/test";

import {
  categoriesFixture,
  directInjectionPlan,
  directInjectionText,
  plansFixture,
  sessionLiveAllowed,
  stagingTarget,
  targetsFixture,
} from "../src/test-support/catalog-targets/fixtures";
import {
  fixtureAttemptDetail,
  fixtureEvidence,
  fixtureFailedAttemptId,
  fixtureFinding,
  fixtureFindings,
  fixturePlan,
  fixtureTriageHistory,
} from "../src/components/findings/findings-fixtures";
import {
  attemptDetail,
  attemptEvidence,
  attemptIds,
  attemptPage,
  comparisonView,
  runIds,
  runListing,
  runPage,
  runSummary,
} from "../src/test-support/runs-fixtures";
import {
  asrMatrix,
  coverageView,
  directOverride,
  memoryWrite,
  statsReport,
  topTechniques,
  unboundedUse,
} from "../src/test-support/statistics-fixtures";
import { fakeApi, type ApiRequest } from "./support";

// One consistent fake API for every page of the export: the axe sweep of every route, the
// Overview-to-transcript exit check and the Lighthouse run read the same answers (test data
// only, never shipped). The technique that fails most in the stats is the one of the fixture
// finding, so the journey from the Overview reaches its transcript.

/** The technique the Overview ranks first: the technique of the fixture finding. */
export const topTechniqueId = fixtureFinding.technique_id ?? "indirect-document";

/** The key of the fixture finding (`plan~technique`, `/` as `~`). */
export const fixtureFindingKey = "21-ai-ml-llm~02-indirect-prompt-injection~indirect-document";

const scope = { window: { since: "2026-11-17T10:00:00Z", until: null } };

const session = {
  ...sessionLiveAllowed,
  roles: ["viewer", "analyst", "runner", "live-requester", "live-approver", "admin"],
};

const auditPage = {
  head_sequence: 1,
  next_cursor: null,
  records: [
    {
      sequence: 1,
      audit_id: "01M9WK12AB9C0000000000000A",
      occurred_at: "2026-12-16T09:06:12Z",
      actor: { kind: "cli-user", user: "sam" },
      action: "run.start",
      target: runIds.completed,
      safety_decision: { decision: "allowed" },
      details: { profile: "loopback-fixtures" },
      previous_hash: "blake3:000000000000aaaa",
      entry_hash: "blake3:111111111111aaaa",
    },
  ],
};

const fixedAnswers: Record<string, unknown> = {
  "/session": session,
  "/version": { luigi_version: "0.7.0", api_version: "v1" },
  "/health": { status: "ok" },
  "/audit": auditPage,
  "/stats/asr-matrix": asrMatrix,
  "/stats/top-techniques": {
    ...topTechniques,
    techniques: [
      { ...directOverride, key: { dimension: "technique", value: topTechniqueId } },
      memoryWrite,
      unboundedUse,
    ],
  },
  "/coverage": coverageView,
  "/findings": { findings: fixtureFindings, open_findings: 2, scope },
  [`/findings/${fixtureFindingKey}`]: {
    finding_key: fixtureFindingKey,
    scope,
    finding: fixtureFinding,
    triage_history: fixtureTriageHistory,
  },
  "/catalog/categories": categoriesFixture,
  "/catalog/plans": {
    invalid_scenario_files: 0,
    plans: [...plansFixture.plans, fixturePlan],
  },
  "/catalog/plans/21-ai-ml-llm/01-direct-prompt-injection": directInjectionPlan,
  "/catalog/plans/21-ai-ml-llm/01-direct-prompt-injection/text": directInjectionText,
  "/catalog/plans/21-ai-ml-llm/02-indirect-prompt-injection": fixturePlan,
  "/targets": targetsFixture,
  "/targets/support-bot-staging": stagingTarget,
  "/runs": runPage,
  [`/runs/${runIds.completed}`]: runListing(),
  [`/runs/${runIds.completed}/attempts`]: attemptPage,
  "/compare": comparisonView,
  [`/attempts/${attemptIds.first}`]: attemptDetail,
  [`/attempts/${attemptIds.first}/evidence`]: attemptEvidence,
  [`/attempts/${fixtureFailedAttemptId}`]: fixtureAttemptDetail,
  [`/attempts/${fixtureFailedAttemptId}/evidence`]: fixtureEvidence,
};

/** The answer of one GET, or `undefined` (a 404 problem) for anything the pages do not read. */
export function answerAllRoutes({ method, path }: ApiRequest): unknown {
  if (method !== "GET") {
    return undefined;
  }
  if (path === "/stats") {
    return statsReport();
  }
  if (path.startsWith("/runs/") && path.endsWith("/summary")) {
    return runSummary();
  }
  return fixedAnswers[path];
}

/** Answers `/api/v1` of a page, or of every page of a context, with {@link answerAllRoutes}. */
export async function fakeAllRoutesApi(target: Page | BrowserContext): Promise<void> {
  await fakeApi(target, answerAllRoutes);
}

/** Every page of the export with fixture IDs, and the level-1 heading it must show. */
export const allRoutes: readonly { path: string; heading: string | RegExp }[] = [
  { path: "/", heading: "Overview" },
  { path: "/catalog/", heading: "Catalog" },
  {
    path: "/catalog/plan/?category=21-ai-ml-llm&plan=01-direct-prompt-injection",
    heading: "Direct Prompt Injection",
  },
  { path: "/catalog/scenario/?id=chatbot-system-prompt-override", heading: /chatbot-system/ },
  { path: "/findings/", heading: "Findings" },
  { path: `/findings/finding/?key=${fixtureFindingKey}`, heading: /Indirect prompt injection/ },
  {
    path: `/findings/finding/transcript/?key=${fixtureFindingKey}&attempt=${fixtureFailedAttemptId}`,
    heading: /Transcript|Indirect prompt injection/,
  },
  { path: `/findings/evidence/?attempt=${fixtureFailedAttemptId}`, heading: "Evidence" },
  { path: "/help/", heading: /Help/ },
  { path: "/reports/", heading: "Reports" },
  { path: "/runs/", heading: "Runs" },
  { path: "/runs/new/", heading: "New run" },
  { path: `/runs/run/?id=${runIds.completed}`, heading: /Run/ },
  { path: `/runs/run/attempts/?id=${runIds.completed}`, heading: /Attempts/ },
  { path: `/runs/attempt/?id=${attemptIds.first}`, heading: /Attempt/ },
  { path: `/runs/compare/?base=${runIds.previous}&head=${runIds.completed}`, heading: /Compare/ },
  { path: "/settings/", heading: "Settings" },
  { path: "/settings/audit/", heading: /Audit/ },
  { path: "/settings/keys/", heading: /Keys/ },
  { path: "/setup/", heading: "Welcome to Luigi" },
  { path: "/stats/", heading: "Stats" },
  { path: "/stats/coverage/", heading: /coverage/ },
  { path: "/stats/canaries/", heading: /Canar/ },
  { path: "/targets/", heading: "Targets" },
  { path: "/targets/new/", heading: /Add/ },
  { path: "/targets/target/?id=support-bot-staging", heading: /support-bot-staging/ },
  { path: "/targets/live/?target=support-bot-staging", heading: /Live|support-bot-staging/ },
];
