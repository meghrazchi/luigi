/**
 * The typed seam between the UI and `luigi-api` (ADR-0014, ADR-0065). Paths, parameters, bodies
 * and answers come from `schema.gen.ts`, which `pnpm api-types` generates from the committed
 * OpenAPI document; this file is a small fetch wrapper around those types and ships no runtime
 * code of its own beyond it. Components never call it: hooks in `src/data/` do.
 */
import type { components, paths } from "./schema.gen";

/** A schema of the API by name, such as `ApiSchema<"RunPage">`. */
export type ApiSchema<Name extends keyof components["schemas"]> = components["schemas"][Name];

/** An RFC 9457 problem, the body of every API error (`application/problem+json`). */
export type Problem = ApiSchema<"Problem">;

/** The HTTP methods the API uses. */
export type ApiMethod = "get" | "post";

/** The operation behind a path and method, when the path has it. */
export type ApiOperation<Path extends keyof paths, Method extends ApiMethod> = paths[Path][Method];

/** The successful statuses the API answers with JSON. */
type SuccessStatus = 200 | 201 | 202;

/** The JSON body of an operation's successful answer; `never` when it has none. */
export type ApiResponse<Operation> = Operation extends { responses: infer Responses }
  ? {
      [Status in keyof Responses & SuccessStatus]: Responses[Status] extends {
        content: { "application/json": infer Body };
      }
        ? Body
        : never;
    }[keyof Responses & SuccessStatus]
  : never;

/** The paths that answer `method` with a JSON body (so not the event stream or metrics). */
export type ApiPath<Method extends ApiMethod> = {
  [Path in keyof paths]: [ApiResponse<ApiOperation<Path, Method>>] extends [never] ? never : Path;
}[keyof paths];

type ParameterPart<Operation, Part extends "path" | "query"> = Operation extends {
  parameters: infer Parameters;
}
  ? Part extends keyof Parameters
    ? [NonNullable<Parameters[Part]>] extends [never]
      ? unknown
      : Partial<Pick<Parameters, Part>> extends Pick<Parameters, Part>
        ? Partial<Record<Part, NonNullable<Parameters[Part]>>>
        : Record<Part, Parameters[Part]>
    : unknown
  : unknown;

type BodyPart<Operation> = Operation extends {
  requestBody: { content: { "application/json": infer Body } };
}
  ? { body: Body }
  : unknown;

/** What a call takes: `path` and `query` parameters and the JSON `body`, as the operation needs. */
export type ApiRequest<Operation> = ParameterPart<Operation, "path"> &
  ParameterPart<Operation, "query"> &
  BodyPart<Operation> & { signal?: AbortSignal };

/** The request argument of a call; optional when the operation needs nothing. */
export type ApiRequestArguments<Operation> =
  Partial<ApiRequest<Operation>> extends ApiRequest<Operation>
    ? [request?: ApiRequest<Operation>]
    : [request: ApiRequest<Operation>];

/** A failed API call, with the RFC 9457 problem the API sent when it sent one (brief 6.8). */
export class ApiError extends Error {
  /** The HTTP status; 0 when Luigi did not answer at all. */
  readonly status: number;
  /** The problem body, when the answer was a problem. */
  readonly problem: Problem | undefined;

  constructor(status: number, message: string, problem?: Problem) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.problem = problem;
  }

  /** What to do next, from the problem's `hint`. */
  get hint(): string | undefined {
    return this.problem?.hint;
  }

  /** The kind of problem, such as `not-found`: the end of the problem's `type`. */
  get kind(): string | undefined {
    return this.problem?.type.replace(/^urn:luigi:problem:/, "");
  }
}

/** Options of {@link createApiClient}. */
export interface ApiClientOptions {
  /** The session's API token; `null` when there is none, which fails the call as a 401. */
  getToken: () => string | null;
  /** Called on every 401, so the session can forget the token and ask for it again. */
  onUnauthorized?: () => void;
  /** Base URL of the API; `/api/v1` on the origin that served the UI. */
  baseUrl?: string;
  /** Injected for tests; defaults to the browser's `fetch`. */
  fetchImplementation?: typeof fetch;
}

/** The typed calls hooks use. */
export interface ApiClient {
  get<Path extends ApiPath<"get">>(
    path: Path,
    ...request: ApiRequestArguments<ApiOperation<Path, "get">>
  ): Promise<ApiResponse<ApiOperation<Path, "get">>>;
  post<Path extends ApiPath<"post">>(
    path: Path,
    ...request: ApiRequestArguments<ApiOperation<Path, "post">>
  ): Promise<ApiResponse<ApiOperation<Path, "post">>>;
}

/** The base URL of the API on the origin that served the UI. */
export const apiBaseUrl = "/api/v1";

/** Whether a value has the shape of a {@link Problem}. */
export function isProblem(value: unknown): value is Problem {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const candidate = value as Record<string, unknown>;
  return (
    typeof candidate.type === "string" &&
    typeof candidate.title === "string" &&
    typeof candidate.status === "number" &&
    typeof candidate.detail === "string" &&
    typeof candidate.hint === "string"
  );
}

async function readError(response: Response): Promise<ApiError> {
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    body = undefined;
  }
  if (isProblem(body)) {
    return new ApiError(response.status, body.detail, body);
  }
  return new ApiError(response.status, `The request failed with status ${response.status}.`);
}

type ParameterValue = string | number | boolean | null | undefined;

/** Fills `{name}` segments of a path template, encoding each value. */
export function fillPath(template: string, values: Record<string, ParameterValue> = {}): string {
  return template.replace(/\{([^}]+)\}/g, (_segment, name: string) =>
    encodeURIComponent(String(values[name] ?? "")),
  );
}

/** The query string of the given parameters, without empty values; `""` when there are none. */
export function queryString(values: Record<string, ParameterValue> = {}): string {
  const search = new URLSearchParams();
  Object.entries(values).forEach(([name, value]) => {
    if (value !== undefined && value !== null) {
      search.append(name, String(value));
    }
  });
  const text = search.toString();
  return text === "" ? "" : `?${text}`;
}

interface UntypedRequest {
  path?: Record<string, ParameterValue>;
  query?: Record<string, ParameterValue>;
  body?: unknown;
  signal?: AbortSignal;
}

/**
 * Creates the API client. Every call sends `Authorization: Bearer <token>` to the same origin
 * (ADR-0065); the token is never put in a URL or logged.
 */
export function createApiClient(options: ApiClientOptions): ApiClient {
  const baseUrl = options.baseUrl ?? apiBaseUrl;
  const fetchImplementation = options.fetchImplementation ?? globalThis.fetch.bind(globalThis);

  async function call(method: ApiMethod, path: string, request: UntypedRequest = {}) {
    const token = options.getToken();
    if (token === null) {
      options.onUnauthorized?.();
      throw new ApiError(401, "Enter the API token of `luigi serve` to continue.");
    }
    const headers: Record<string, string> = {
      Accept: "application/json, application/problem+json",
      Authorization: `Bearer ${token}`,
    };
    if (request.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    let response: Response;
    try {
      response = await fetchImplementation(
        `${baseUrl}${fillPath(path, request.path)}${queryString(request.query)}`,
        {
          method: method.toUpperCase(),
          headers,
          body: request.body === undefined ? undefined : JSON.stringify(request.body),
          credentials: "same-origin",
          signal: request.signal,
        },
      );
    } catch (error) {
      if (request.signal?.aborted === true) {
        throw error;
      }
      throw new ApiError(0, "Luigi did not answer. Check that `luigi serve` is still running.");
    }
    if (!response.ok) {
      if (response.status === 401) {
        options.onUnauthorized?.();
      }
      throw await readError(response);
    }
    return (await response.json()) as unknown;
  }

  return {
    get: (path, ...request) => call("get", path, request[0]) as never,
    post: (path, ...request) => call("post", path, request[0]) as never,
  };
}
