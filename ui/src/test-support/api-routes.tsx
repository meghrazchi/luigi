import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, type RenderResult } from "@testing-library/react";
import type { ReactElement } from "react";

import { ApiSessionProvider } from "@/data/api-session/ApiSessionProvider";
import { storeSessionToken } from "@/data/api-session/session-token";
import { ToastProvider } from "@/design-system/toast/Toast";
import { TooltipProvider } from "@/design-system/tooltip/Tooltip";

/** A JSON answer of the API. */
export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

/** An RFC 9457 problem answer of the API, such as 404 `not-found`. */
export function problemResponse(status: number, kind: string, hint = "check the ID"): Response {
  return jsonResponse(
    {
      type: `urn:luigi:problem:${kind}`,
      title: kind,
      status,
      detail: `the request failed: ${kind}`,
      hint,
    },
    status,
  );
}

/** The URL a fetch call asked for. */
export function requestUrl(input: RequestInfo | URL | undefined): string {
  if (input === undefined) {
    return "";
  }
  if (typeof input === "string") {
    return input;
  }
  return input instanceof URL ? input.href : input.url;
}

/** Every URL a fetch mock was asked for, in order. */
export function requestedUrls(fetchMock: ReturnType<typeof vi.fn<typeof fetch>>): string[] {
  return fetchMock.mock.calls.map((call) => requestUrl(call[0]));
}

/** An answer for one API path: a JSON body, or a function of the request URL. */
export type ApiRoute = unknown;

/**
 * Renders a page with the providers of the app, a stored token and a fake API: `routes` maps an
 * API path such as `/findings` (without `/api/v1` and the query) to its answer. Unknown paths
 * answer 404. Returns the fetch mock to check the requests.
 */
export function renderWithApi(
  element: ReactElement,
  routes: Record<string, ApiRoute>,
): RenderResult & { fetchMock: ReturnType<typeof vi.fn<typeof fetch>> } {
  storeSessionToken("test-token");
  const fetchMock = vi.fn<typeof fetch>((input) => {
    const url = new URL(requestUrl(input), "http://127.0.0.1:7878");
    const path = decodeURIComponent(url.pathname.replace(/^\/api\/v1/, ""));
    const route = routes[path];
    if (route === undefined) {
      return Promise.resolve(problemResponse(404, "not-found"));
    }
    if (typeof route === "function") {
      return Promise.resolve((route as (url: URL) => Response)(url));
    }
    return Promise.resolve(jsonResponse(route));
  });
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: Infinity } },
  });
  const result = render(
    <QueryClientProvider client={queryClient}>
      <ApiSessionProvider fetchImplementation={fetchMock}>
        <TooltipProvider>
          <ToastProvider>{element}</ToastProvider>
        </TooltipProvider>
      </ApiSessionProvider>
    </QueryClientProvider>,
  );
  return { ...result, fetchMock };
}
