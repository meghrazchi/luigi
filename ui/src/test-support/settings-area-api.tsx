import { QueryClientProvider } from "@tanstack/react-query";
import { render, type RenderResult } from "@testing-library/react";
import type { ReactElement } from "react";

import type { ApiSchema } from "@/data/api-client/api-client";
import { ApiSessionProvider } from "@/data/api-session/ApiSessionProvider";
import { storeSessionToken } from "@/data/api-session/session-token";
import { createLuigiQueryClient } from "@/data/query-provider/QueryProvider";
import { ToastProvider } from "@/design-system/toast/Toast";
import { TooltipProvider } from "@/design-system/tooltip/Tooltip";

/**
 * Typed API fixtures and a fake API for the settings, audit, help and setup pages. Values are
 * test data only; the shipped UI never shows invented numbers.
 */

export const sessionFixture: ApiSchema<"Session"> = {
  mode: "local",
  user: "sam",
  roles: ["viewer", "runner", "analyst", "live-requester", "live-approver", "admin"],
  live: {
    allow_live: false,
    can_start_live_runs: false,
    start_live_runs: "confirm live runs in the CLI with luigi run --mode live --confirm-live",
  },
};

export const versionFixture: ApiSchema<"Version"> = { luigi_version: "0.7.0", api_version: "v1" };

function auditRecord(
  sequence: number,
  overrides: Partial<ApiSchema<"AuditRecordView">> = {},
): ApiSchema<"AuditRecordView"> {
  return {
    sequence,
    audit_id: `01M9WK12AB9C0000000000000${sequence.toString()}`,
    occurred_at: `2026-12-16T09:0${sequence.toString()}:12Z`,
    actor: { kind: "cli-user", user: "sam" },
    action: "run.start",
    target: "01M9WK12AB9C00000000000000",
    safety_decision: { decision: "allowed" },
    details: { profile: "loopback-fixtures" },
    previous_hash: `blake3:${(sequence - 1).toString().padStart(12, "0")}aaaa`,
    entry_hash: `blake3:${sequence.toString().padStart(12, "0")}aaaa`,
    ...overrides,
  };
}

/** Three linked records, newest first, and one older page. */
export const auditPageFixture: ApiSchema<"AuditPage"> = {
  head_sequence: 4,
  next_cursor: 2,
  records: [
    auditRecord(4, {
      action: "live.dry-run",
      target: "support-bot-staging",
      actor: { kind: "mcp-client", client: "claude-desktop" },
      safety_decision: { decision: "blocked", violations: ["host is not in scope"] },
    }),
    auditRecord(3, { actor: { kind: "ui-session", user: "sam", session: "s-1" } }),
  ],
};

export const olderAuditPageFixture: ApiSchema<"AuditPage"> = {
  head_sequence: 4,
  next_cursor: null,
  records: [
    auditRecord(2, { actor: { kind: "system", component: "reconciler" }, details: null }),
    auditRecord(1, {
      actor: "unknown-shape",
      safety_decision: { decision: "not-evaluated" },
      action: "run.abort-request",
    }),
  ],
};

export const runningRunsFixture: ApiSchema<"RunPage"> = {
  next_cursor: null,
  runs: [
    {
      run_id: "01J9X8B2000000000000000000",
      status: "running",
      execution_mode: "sandbox",
      profile: "loopback-fixtures",
      sandbox_backend: "loopback",
      trigger: "ui",
      started_at: "2026-12-16T09:00:00Z",
      finished_at: null,
      planned_attempts: 480,
      scheduled_attempts: 320,
      finished_attempts: 312,
    },
  ],
};

/** Builds a `Response` with a JSON body. */
export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": status >= 400 ? "application/problem+json" : "application/json" },
  });
}

/** A problem answer, as the API sends for errors. */
export function problemResponse(status: number, detail: string, hint = "try again"): Response {
  return jsonResponse(
    { type: "urn:luigi:problem:x", title: "Problem", status, detail, hint },
    status,
  );
}

/** The URL of a `fetch` input. */
export function requestUrl(input: Parameters<typeof fetch>[0]): string {
  return typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
}

/** The URLs a fake `fetch` was called with, in order. */
export function requestedUrls(fakeApi: { mock: { calls: Parameters<typeof fetch>[] } }): string[] {
  return fakeApi.mock.calls.map((call) => requestUrl(call[0]));
}

/**
 * A fake `fetch` answering by path (without `/api/v1` and the query). A function answer gets the
 * full URL; a missing path answers 404.
 */
export function createFakeApi(routes: Record<string, unknown>) {
  return vi.fn<typeof fetch>((input) => {
    const url = requestUrl(input);
    const path = url.replace(/^.*\/api\/v1/, "").split("?")[0] ?? "";
    const answer = routes[path];
    if (answer === undefined) {
      return Promise.resolve(problemResponse(404, `no route ${path}`));
    }
    if (typeof answer === "function") {
      return Promise.resolve((answer as (url: string) => Response | Promise<Response>)(url));
    }
    return Promise.resolve(jsonResponse(answer));
  });
}

/** Renders a page with a token, the Query cache, the API session on `fetchImplementation`. */
export function renderWithApi(
  element: ReactElement,
  fetchImplementation: typeof fetch,
): RenderResult {
  storeSessionToken("test-token");
  const queryClient = createLuigiQueryClient();
  queryClient.setDefaultOptions({ queries: { retry: false, staleTime: 30_000 } });
  return render(
    <QueryClientProvider client={queryClient}>
      <ApiSessionProvider fetchImplementation={fetchImplementation}>
        <TooltipProvider>
          <ToastProvider>{element}</ToastProvider>
        </TooltipProvider>
      </ApiSessionProvider>
    </QueryClientProvider>,
  );
}
