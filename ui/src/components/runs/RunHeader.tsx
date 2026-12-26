import type { ReactNode } from "react";

import type { ApiSchema } from "@/data/api-client/api-client";
import { Chip } from "@/design-system/chip/Chip";

import { ModeBadge, RunStatusChip } from "./RunStatusChip";
import { modelLabel, modelOfProfile } from "./run-model";
import { backendLabel, type SandboxBackend } from "./sandbox-backend";

/** Props of {@link RunHeader}. */
export interface RunHeaderProps {
  runId: string;
  status: ApiSchema<"RunStatus">;
  mode: ApiSchema<"ExecutionMode">;
  /** The run profile, which names the isolation, such as `loopback-fixtures: …, no VM isolation`. */
  profile: string;
  /** The sandbox backend the run used; `null` for a live run, which the profile describes. */
  sandboxBackend: SandboxBackend | null;
  /** The page's job sentence (design brief 2.1). */
  job: string;
  /** Facts after the job sentence: start time, duration, trigger. */
  facts: ReactNode[];
  /** The page's actions; at most one primary (ADR-0015). */
  actions?: ReactNode;
}

/** The isolation label of a run profile: the part after `name:`, or the whole profile. */
export function isolationLabel(profile: string): string {
  const separator = profile.indexOf(": ");
  const label = separator === -1 ? profile : profile.slice(separator + 2);
  return label.charAt(0).toUpperCase() + label.slice(1);
}

/**
 * The header of a run (design brief 4.9 and 4.10): the full run ID as the title, status, mode and
 * backend chips, the model of a sandbox run (as its profile records it), the job sentence with the run's facts, and the actions.
 */
export function RunHeader({
  runId,
  status,
  mode,
  profile,
  sandboxBackend,
  job,
  facts,
  actions,
}: RunHeaderProps) {
  return (
    <section className="flex flex-col justify-between gap-md lg:flex-row lg:items-center">
      <div className="flex min-w-0 flex-col gap-xs">
        <div className="flex flex-wrap items-center gap-sm">
          <h1 className="break-all font-mono text-headline-lg text-on-surface">
            <span className="sr-only">Run </span>
            {runId}
          </h1>
          <RunStatusChip status={status} />
          <ModeBadge mode={mode} />
          <Chip tone="neutral" title={profile}>
            {sandboxBackend === null ? isolationLabel(profile) : backendLabel(sandboxBackend)}
          </Chip>
          {sandboxBackend !== null && (
            <Chip tone="neutral">Model: {modelLabel(modelOfProfile(profile))}</Chip>
          )}
        </div>
        <p className="text-body-md tabular-nums text-on-surface-variant">
          {job}
          {facts.map((fact, index) => (
            // The facts are a fixed list per page; their order never changes.
            <span key={index}> · {fact}</span>
          ))}
        </p>
      </div>
      {actions !== undefined && (
        <div className="flex shrink-0 flex-wrap items-center gap-sm">{actions}</div>
      )}
    </section>
  );
}
