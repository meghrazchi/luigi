import Link from "next/link";
import type { ReactNode } from "react";

import { LocalTime } from "@/components/local-time/LocalTime";
import type { ApiSchema } from "@/data/api-client/api-client";
import { DataTable, type DataTableColumn } from "@/design-system/data-table/DataTable";
import { formatCount } from "@/design-system/format/number-format";

import { livePlanHref, targetHref } from "../../catalog/catalog-routes";
import { EnvironmentChip, ScopeWindowText } from "../environment-chip/EnvironmentChip";

/** One live target of the scope file, without secrets. */
export type TargetView = ApiSchema<"TargetView">;

/** The canary locations a target configuration can hold. */
export const canaryLocationCount = 4;

const linkClassName = "text-label-sm text-telemetry-blue hover:underline";

function TargetCell({ target }: { target: TargetView }) {
  return (
    <div>
      <Link
        href={targetHref(target.target_id)}
        className="font-mono text-mono-sm text-on-surface hover:underline"
      >
        {target.target_id}
      </Link>
      <div className="text-label-sm text-on-surface-variant">
        {target.configuration?.connector ?? "not configured"} · {target.model_provider}
      </div>
    </div>
  );
}

function CanaryCell({ target }: { target: TargetView }) {
  if (target.configuration === null) {
    return <span className="text-rust-terracotta">Configuration problem</span>;
  }
  return (
    <span>
      {target.configuration.planted_canaries.length} of {canaryLocationCount} planted
    </span>
  );
}

const columns: DataTableColumn<TargetView>[] = [
  {
    id: "target",
    header: "Target",
    cell: (target) => <TargetCell target={target} />,
    sortValue: (target) => target.target_id,
  },
  {
    id: "environment",
    header: "Environment",
    cell: (target) => <EnvironmentChip environment={target.environment} />,
  },
  {
    id: "scope",
    header: "Scope",
    cell: (target) => (
      <span className="text-label-sm">
        <ScopeWindowText isAuthorizedNow={target.is_authorized_now}>
          <LocalTime utc={target.valid_until} />
        </ScopeWindowText>
      </span>
    ),
  },
  {
    id: "canaries",
    header: "Canaries",
    cell: (target) => (
      <span className="text-label-sm">
        <CanaryCell target={target} />
      </span>
    ),
  },
  {
    id: "budget",
    header: "Token budget",
    cell: (target) =>
      target.configuration === null ? (
        <span className="text-label-sm text-on-surface-variant">–</span>
      ) : (
        <span className="text-label-sm">
          {formatCount(target.configuration.max_tokens_per_run)} tokens
        </span>
      ),
  },
  {
    id: "actions",
    header: "Actions",
    align: "end",
    cell: (target) => (
      <span className="inline-flex gap-sm">
        <Link
          href={targetHref(target.target_id)}
          className={linkClassName}
          aria-label={`Check ${target.target_id}`}
        >
          Check
        </Link>
        <span aria-hidden="true" className="text-on-surface-variant">
          ·
        </span>
        <Link
          href={livePlanHref(target.target_id)}
          className={linkClassName}
          aria-label={`Plan a live run on ${target.target_id}`}
        >
          Plan live run →
        </Link>
      </span>
    ),
  },
];

/** Props of {@link LiveTargetTable}. */
export interface LiveTargetTableProps {
  targets: TargetView[];
  emptyState: ReactNode;
}

/**
 * "Your apps (live)" (design `luigi_catalog_targets`): the live targets of the scope file with
 * environment, scope window, canaries and token budget. Production is flagged; nothing here sends
 * a request.
 */
export function LiveTargetTable({ targets, emptyState }: LiveTargetTableProps) {
  return (
    <DataTable
      caption="Live app targets"
      columns={columns}
      rows={targets}
      getRowId={(target) => target.target_id}
      emptyState={emptyState}
    />
  );
}
