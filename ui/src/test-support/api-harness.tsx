import { QueryClientProvider } from "@tanstack/react-query";
import { render, type RenderResult } from "@testing-library/react";
import type { ReactElement } from "react";

import { ApiSessionProvider } from "@/data/api-session/ApiSessionProvider";
import { storeSessionToken } from "@/data/api-session/session-token";
import { createLuigiQueryClient } from "@/data/query-provider/QueryProvider";
import { ToastProvider } from "@/design-system/toast/Toast";
import { TooltipProvider } from "@/design-system/tooltip/Tooltip";

/** One recorded API call. */
export interface ApiCall {
  method: string;
  path: string;
  query: URLSearchParams;
  body: unknown;
}

/** What a route answers: a JSON body (200), or a status with a body, or a ready Response. */
export type ApiAnswer = unknown;

/** Routes by `"GET /runs/{id}"`-style keys with real paths, such as `"GET /runs/01M…"`. */
export type ApiRoutes = Record<string, unknown>;

/** A JSON answer with a status other than 200. */
export function withStatus(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": status >= 400 ? "application/problem+json" : "application/json" },
  });
}

/** A JSON answer that never settles, to keep a read loading. */
export const pendingAnswer = { pending: true } as const;

/** A fake `fetch` that answers from `routes` and records every call. */
export function createFakeApi(routes: ApiRoutes) {
  const calls: ApiCall[] = [];
  const fetchImplementation = vi.fn<typeof fetch>((input, init) => {
    const url = new URL(input as string, "http://127.0.0.1:7878");
    const method = (init?.method ?? "GET").toUpperCase();
    const path = url.pathname.replace(/^\/api\/v1/, "");
    const body = typeof init?.body === "string" ? (JSON.parse(init.body) as unknown) : undefined;
    const call = { method, path, query: url.searchParams, body };
    calls.push(call);
    const route = routes[`${method} ${path}`];
    if (route === undefined) {
      return Promise.resolve(
        withStatus(404, {
          type: "urn:luigi:problem:not-found",
          title: "Not found",
          status: 404,
          detail: `no fake route for ${method} ${path}`,
          hint: "add it to the test",
        }),
      );
    }
    const answer = typeof route === "function" ? (route as (c: ApiCall) => ApiAnswer)(call) : route;
    if (answer === pendingAnswer) {
      return new Promise<Response>(() => undefined);
    }
    if (answer instanceof Response) {
      return Promise.resolve(answer.clone());
    }
    if (answer instanceof Promise) {
      return answer as Promise<Response>;
    }
    return Promise.resolve(withStatus(200, answer));
  });
  return { fetchImplementation, calls };
}

/** Renders a page with a stored token, the Query cache, the API session, tooltips and toasts. */
export function renderWithApi(
  element: ReactElement,
  routes: ApiRoutes,
): RenderResult & {
  calls: ApiCall[];
  fetchImplementation: ReturnType<typeof vi.fn<typeof fetch>>;
} {
  storeSessionToken("test-token");
  const { fetchImplementation, calls } = createFakeApi(routes);
  const queryClient = createLuigiQueryClient();
  const result = render(
    <QueryClientProvider client={queryClient}>
      <ApiSessionProvider fetchImplementation={fetchImplementation}>
        <TooltipProvider>
          <ToastProvider>{element}</ToastProvider>
        </TooltipProvider>
      </ApiSessionProvider>
    </QueryClientProvider>,
  );
  return { ...result, calls, fetchImplementation };
}

/** One server-sent event as text. */
export function sseFrame(event: string, data: unknown, id?: number): string {
  return `${id === undefined ? "" : `id: ${String(id)}\n`}event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
}

/** A streaming `text/event-stream` answer the test writes to and closes. */
export function createSseStream() {
  const encoder = new TextEncoder();
  let streamController: ReadableStreamDefaultController<Uint8Array> | undefined;
  const response = new Response(
    new ReadableStream<Uint8Array>({
      start(controller) {
        streamController = controller;
      },
    }),
    { status: 200, headers: { "Content-Type": "text/event-stream" } },
  );
  return {
    response,
    send(text: string) {
      streamController?.enqueue(encoder.encode(text));
    },
    close() {
      streamController?.close();
    },
  };
}
