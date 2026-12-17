"use client";

import { useQuery, type UseQueryResult } from "@tanstack/react-query";

import type {
  ApiError,
  ApiOperation,
  ApiPath,
  ApiRequestArguments,
  ApiResponse,
} from "../api-client/api-client";
import { useApiSession } from "./ApiSessionProvider";

// Pages import this module, the app shell does not: TanStack Query's observer stays out of the
// shared first load (ADR-0064 budget).

/**
 * Reads one API path into the TanStack Query cache, typed by the OpenAPI document. The query key
 * is the path and its parameters, so the same call shares one cache entry.
 */
export function useApiQuery<Path extends ApiPath<"get">>(
  path: Path,
  ...request: ApiRequestArguments<ApiOperation<Path, "get">>
): UseQueryResult<ApiResponse<ApiOperation<Path, "get">>, ApiError> {
  const { client, status } = useApiSession();
  const [parameters] = request;
  return useQuery({
    queryKey: ["api", path, parameters ?? {}],
    queryFn: ({ signal }) =>
      client.get(
        path,
        ...([{ ...parameters, signal }] as ApiRequestArguments<ApiOperation<Path, "get">>),
      ),
    enabled: status === "ready",
  });
}
