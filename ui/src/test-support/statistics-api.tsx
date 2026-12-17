import { QueryClientProvider } from "@tanstack/react-query";
import { render, type RenderResult } from "@testing-library/react";
import type { ReactElement } from "react";

import { ApiSessionProvider } from "@/data/api-session/ApiSessionProvider";
import { storeSessionToken } from "@/data/api-session/session-token";
import { createLuigiQueryClient } from "@/data/query-provider/QueryProvider";
import { TooltipProvider } from "@/design-system/tooltip/Tooltip";

import { plansFixture } from "./catalog-targets/fixtures";
import {
  asrMatrix,
  completedRun,
  coverageView,
  findingsView,
  runningRun,
  statsReport,
  topTechniques,
} from "./statistics-fixtures";

export * from "./statistics-fixtures";

/** An API answer of a fake route: a body, or a status with an RFC 9457 problem. */
export type FakeAnswer = unknown;

/** A fake route: an answer, or a function of the request URL. */
export type FakeRoute = FakeAnswer;

/** Answers with a problem instead of a body. */
export class FakeProblem {
  constructor(
    readonly status: number,
    readonly detail: string,
    readonly hint?: string,
  ) {}
}

/** The URL a fetch was called with. */
export function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") {
    return input;
  }
  return input instanceof URL ? input.href : input.url;
}

/** Every URL a fake fetch was called with. */
export function requestedUrls(fetchMock: {
  mock: { calls: [RequestInfo | URL, RequestInit?][] };
}): string[] {
  return fetchMock.mock.calls.map(([input]) => requestUrl(input));
}

/** A fetch that answers `/api/v1<path>` from `routes`, and 404 for anything else. */
export function fakeApiFetch(routes: Record<string, FakeRoute>) {
  return vi.fn<typeof fetch>((input) => {
    const url = new URL(requestUrl(input), "http://luigi.test");
    const path = url.pathname.replace(/^\/api\/v1/, "");
    const route = routes[path];
    const answer: FakeAnswer =
      route === undefined
        ? new FakeProblem(404, `no fake for ${path}`)
        : typeof route === "function"
          ? (route as (url: URL) => FakeAnswer)(url)
          : route;
    if (answer instanceof FakeProblem) {
      return Promise.resolve(
        new Response(
          JSON.stringify({
            type: "urn:luigi:problem:invalid-request",
            title: answer.detail,
            status: answer.status,
            detail: answer.detail,
            hint: answer.hint,
          }),
          { status: answer.status, headers: { "Content-Type": "application/problem+json" } },
        ),
      );
    }
    return Promise.resolve(
      new Response(JSON.stringify(answer), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
  });
}

/** Renders a page with a stored token, the Query cache, the API session on `fetchMock` and tooltips. */
export function renderWithApi(element: ReactElement, fetchMock: typeof fetch): RenderResult {
  storeSessionToken("test-token");
  const queryClient = createLuigiQueryClient();
  return render(
    <QueryClientProvider client={queryClient}>
      <ApiSessionProvider fetchImplementation={fetchMock}>
        <TooltipProvider>{element}</TooltipProvider>
      </ApiSessionProvider>
    </QueryClientProvider>,
  );
}

/** The default routes of the area, overridable per test. */
export function statisticsRoutes(
  overrides: Record<string, FakeRoute> = {},
): Record<string, FakeRoute> {
  return {
    "/stats": statsReport(),
    "/stats/asr-matrix": asrMatrix,
    "/stats/top-techniques": topTechniques,
    "/coverage": coverageView,
    "/catalog/plans": plansFixture,
    "/findings": findingsView,
    "/runs": (url: URL) =>
      url.searchParams.get("status") === "running"
        ? { runs: [runningRun], next_cursor: null }
        : { runs: [completedRun], next_cursor: null },
    ...overrides,
  };
}
