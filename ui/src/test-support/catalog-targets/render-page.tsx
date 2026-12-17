import { QueryClientProvider } from "@tanstack/react-query";
import { render, type RenderResult } from "@testing-library/react";
import type { ReactElement } from "react";

import { ApiSessionProvider } from "@/data/api-session/ApiSessionProvider";
import { storeSessionToken } from "@/data/api-session/session-token";
import { createLuigiQueryClient } from "@/data/query-provider/QueryProvider";
import { ToastProvider } from "@/design-system/toast/Toast";
import { TooltipProvider } from "@/design-system/tooltip/Tooltip";

/** One fake answer: a status and a JSON body, or `"network"` for no answer at all. */
export type FakeAnswer = { status?: number; body: unknown } | "network" | "pending";

/** Fake answers by `"METHOD /path?query"` (path under `/api/v1`). */
export type FakeRoutes = Record<string, FakeAnswer | FakeAnswer[]>;

/** A recorded call of the fake API. */
export interface RecordedCall {
  key: string;
  body: unknown;
}

/**
 * Renders a page with the app providers, a stored API token and a fake API that answers from
 * `routes`; unknown routes answer 404. Returns the calls it received.
 */
export function renderPageWithApi(
  element: ReactElement,
  routes: FakeRoutes,
): RenderResult & { calls: RecordedCall[] } {
  storeSessionToken("test-token");
  const calls: RecordedCall[] = [];
  const answered = new Map<string, number>();
  const fakeFetch = vi.fn<typeof fetch>((input, init) => {
    const url = (
      typeof input === "string" ? input : input instanceof URL ? input.href : input.url
    ).replace(/^\/api\/v1/, "");
    const key = `${init?.method ?? "GET"} ${url}`;
    const body: unknown = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    calls.push({ key, body });
    const route = routes[key];
    const list = route === undefined ? [] : Array.isArray(route) ? route : [route];
    const index = answered.get(key) ?? 0;
    answered.set(key, index + 1);
    const answer = list[Math.min(index, list.length - 1)] ?? {
      status: 404,
      body: {
        type: "urn:luigi:problem:not-found",
        title: "Not found",
        status: 404,
        detail: `no route ${key}`,
        hint: "check the test routes",
      },
    };
    if (answer === "network") {
      return Promise.reject(new TypeError("Failed to fetch"));
    }
    if (answer === "pending") {
      return new Promise<Response>(() => undefined);
    }
    return Promise.resolve(
      new Response(JSON.stringify(answer.body), {
        status: answer.status ?? 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
  });
  const queryClient = createLuigiQueryClient();
  queryClient.setDefaultOptions({
    queries: { ...queryClient.getDefaultOptions().queries, retry: false },
  });
  const result = render(
    <QueryClientProvider client={queryClient}>
      <ApiSessionProvider fetchImplementation={fakeFetch}>
        <TooltipProvider>
          <ToastProvider>{element}</ToastProvider>
        </TooltipProvider>
      </ApiSessionProvider>
    </QueryClientProvider>,
  );
  return Object.assign(result, { calls });
}
