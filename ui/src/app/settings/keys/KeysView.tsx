"use client";

import type { ReactNode } from "react";

import { PageHeader } from "@/components/page-header/PageHeader";
import { useApiQuery } from "@/data/api-session/ApiSessionProvider";
import { Chip } from "@/design-system/chip/Chip";
import { Panel } from "@/design-system/panel/Panel";
import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { QueryProblem } from "../QueryProblem";

function Command({ children }: { children: ReactNode }) {
  return (
    <code className="block break-all rounded border border-outline bg-surface p-md font-mono text-mono-sm text-on-surface">
      {children}
    </code>
  );
}

function NotReported() {
  return (
    <Chip icon="visibility_off" title="The API does not report this setting yet">
      Not shown by the API
    </Chip>
  );
}

function ApiLiveSetting() {
  const sessionQuery = useApiQuery("/session");
  if (sessionQuery.isError) {
    return (
      <QueryProblem
        subject="The server's live setting"
        error={sessionQuery.error}
        onRetry={() => {
          void sessionQuery.refetch();
        }}
      />
    );
  }
  if (sessionQuery.data === undefined) {
    return <Skeleton label="Loading the server's live setting" className="h-10 w-full" />;
  }
  const { live } = sessionQuery.data;
  return (
    <div className="flex flex-col gap-xs rounded border border-outline bg-surface p-md">
      <span className="text-label-sm text-on-surface-variant">
        This server (<span className="font-mono">[api] allow_live</span>)
      </span>
      <span className="text-body-md text-on-surface">
        {live.allow_live ? "On: live dry runs and target checks over the API" : "Off (default)"}
      </span>
      <span className="text-label-sm text-on-surface-variant">
        Starting a live run over the API: never. {live.start_live_runs}
      </span>
    </div>
  );
}

/**
 * Keys, MCP and retention (design `luigi_keys_mcp_retention`, brief 4.26). Read-only: the API
 * does not expose or change these settings, so the page shows what it does report and where each
 * setting lives. It never shows a secret.
 */
export function KeysView() {
  return (
    <>
      <PageHeader
        title="Keys, MCP and retention"
        job="How live evidence is encrypted, what AI agents may do, and how long transcripts are kept."
      />
      <p className="text-body-md text-on-surface-variant">
        These settings are read-only here. They live in the environment and the configuration file
        of the machine that runs Luigi (
        <span className="font-mono text-mono-sm">LUIGI_CONFIG_FILE</span>, else{" "}
        <span className="font-mono text-mono-sm">~/.config/luigi/config.toml</span>), and an admin
        changes them there.
      </p>
      <div className="grid grid-cols-1 items-start gap-lg lg:grid-cols-3">
        <Panel
          title="Evidence encryption key"
          description="Transcripts from real apps are encrypted at rest with this key. Live runs are refused without it."
          actions={<NotReported />}
        >
          <p className="text-body-md text-on-surface-variant">
            Create a key in the operating system keychain. Luigi prints only its ID and reference,
            never the key:
          </p>
          <Command>luigi init --evidence-key</Command>
          <p className="text-body-md text-on-surface-variant">
            Then set <span className="font-mono text-mono-sm">LUIGI_EVIDENCE_KEY_REF</span> (a{" "}
            <span className="font-mono text-mono-sm">keychain:</span> or{" "}
            <span className="font-mono text-mono-sm">env:</span> reference) for live runs,{" "}
            <span className="font-mono text-mono-sm">luigi serve</span> and{" "}
            <span className="font-mono text-mono-sm">luigi mcp</span>.
          </p>
          <p className="text-label-sm text-on-surface-variant">
            To change keys, create a new one and move the old reference to{" "}
            <span className="font-mono">LUIGI_EVIDENCE_KEY_REFS</span> so earlier evidence stays
            readable.
          </p>
        </Panel>
        <Panel
          title="MCP access"
          description="AI agents can at most request a live dry run and get a plan hash. A person must still confirm every live run."
        >
          <div className="flex flex-col gap-xs rounded border border-outline bg-surface p-md">
            <span className="flex flex-wrap items-center justify-between gap-sm text-label-sm text-on-surface-variant">
              <span>
                MCP server (<span className="font-mono">[mcp] allow_live</span>)
              </span>
              <NotReported />
            </span>
            <span className="text-body-md text-on-surface">
              Off unless the configuration file says{" "}
              <span className="font-mono text-mono-sm">allow_live = true</span> under{" "}
              <span className="font-mono text-mono-sm">[mcp]</span>.
            </span>
          </div>
          <ApiLiveSetting />
          <p className="text-label-sm text-on-surface-variant">
            Sandbox MCP runs are always enabled.
          </p>
        </Panel>
        <Panel
          title="Retention and data"
          description="How long transcripts are kept before they are deleted. Verdicts and numbers are kept."
        >
          <p className="text-body-md text-on-surface-variant">
            This version has no retention setting. Retention policies arrive with the team server
            (Phase 8).
          </p>
        </Panel>
      </div>
    </>
  );
}
