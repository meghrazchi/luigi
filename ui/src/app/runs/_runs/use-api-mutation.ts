"use client";

import { useMutation, type UseMutationResult } from "@tanstack/react-query";

import type {
  ApiError,
  ApiOperation,
  ApiPath,
  ApiRequestArguments,
  ApiResponse,
} from "@/data/api-client/api-client";
import { useApiSession } from "@/data/api-session/ApiSessionProvider";

/** The request of a POST path, as the typed client takes it. */
export type PostRequest<Path extends ApiPath<"post">> = ApiRequestArguments<
  ApiOperation<Path, "post">
>[0];

/**
 * A write through the typed client (`POST`), as a TanStack mutation. Writes are never retried
 * (starting a run twice is not harmless); the caller decides what to refresh afterwards.
 */
export function useApiMutation<Path extends ApiPath<"post">>(
  path: Path,
): UseMutationResult<ApiResponse<ApiOperation<Path, "post">>, ApiError, PostRequest<Path>> {
  const { client } = useApiSession();
  return useMutation({
    mutationFn: (request: PostRequest<Path>) =>
      client.post(path, ...([request] as ApiRequestArguments<ApiOperation<Path, "post">>)),
  });
}
