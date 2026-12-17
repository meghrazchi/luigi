/**
 * The typed seam between the UI and `luigi-api` (ADR-0014). Today it is a small fetch wrapper with
 * hand-written response types; when the Rust OpenAPI spec exists, `openapi-typescript` generates
 * `ApiPaths` and this file becomes a thin adapter around the generated types, with the same
 * `ApiClient` shape for hooks. Components never call it: hooks in `src/data/` do.
 */

/** A failed API call, with the engine's message shape: what, why and how to fix (brief 6.8). */
export class ApiError extends Error {
  readonly status: number;
  readonly hint: string | undefined;

  constructor(status: number, message: string, hint?: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.hint = hint;
  }
}

/** Options of {@link createApiClient}. */
export interface ApiClientOptions {
  /** Base URL of `luigi-api`; empty for the same origin that served the UI. */
  baseUrl?: string;
  /** Injected for tests; defaults to the browser's `fetch`. */
  fetchImplementation?: typeof fetch;
}

/** The calls hooks use. Generated, path-typed methods replace `getJson` later. */
export interface ApiClient {
  getJson<TResponse>(path: string, options?: { signal?: AbortSignal }): Promise<TResponse>;
}

interface ErrorBody {
  message?: unknown;
  hint?: unknown;
}

async function readErrorBody(response: Response): Promise<ErrorBody> {
  try {
    return (await response.json()) as ErrorBody;
  } catch {
    return {};
  }
}

async function readError(response: Response): Promise<ApiError> {
  const body = await readErrorBody(response);
  const message =
    typeof body.message === "string"
      ? body.message
      : `The request failed with status ${String(response.status)}.`;
  const hint = typeof body.hint === "string" ? body.hint : undefined;
  return new ApiError(response.status, message, hint);
}

/** Creates the API client. Requests send cookies of the same origin only (ADR-0027 sessions). */
export function createApiClient(options: ApiClientOptions = {}): ApiClient {
  const baseUrl = options.baseUrl ?? "";
  const fetchImplementation = options.fetchImplementation ?? globalThis.fetch.bind(globalThis);
  return {
    async getJson<TResponse>(path: string, requestOptions: { signal?: AbortSignal } = {}) {
      const response = await fetchImplementation(`${baseUrl}${path}`, {
        method: "GET",
        headers: { Accept: "application/json" },
        credentials: "same-origin",
        signal: requestOptions.signal,
      });
      if (!response.ok) {
        throw await readError(response);
      }
      return (await response.json()) as TResponse;
    },
  };
}
