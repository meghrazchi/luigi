"use client";

import { useState } from "react";

import { PageHeader } from "@/components/page-header/PageHeader";
import { AuditFilters } from "@/components/settings/AuditFilters";
import { AuditLog, AuditRecordDetails } from "@/components/settings/AuditLog";
import {
  checkChainLinks,
  distinctActions,
  emptyAuditFilter,
  filterAuditRecords,
  isAuditFilterActive,
  type AuditRecord,
} from "@/components/settings/audit-format";
import { useApiQuery } from "@/data/api-session/ApiSessionProvider";
import { Button } from "@/design-system/button/Button";
import { Chip } from "@/design-system/chip/Chip";
import { Panel } from "@/design-system/panel/Panel";
import { Skeleton } from "@/design-system/skeleton/Skeleton";
import { EmptyState } from "@/design-system/state-block/StateBlock";

import { QueryProblem } from "../QueryProblem";

/** Records per page; the API allows up to 500. Filters search the page shown. */
export const auditPageSize = 200;

function ChainIndicator({
  records,
  headSequence,
}: {
  records: AuditRecord[];
  headSequence: number;
}) {
  const check = checkChainLinks(records);
  if (check.linked === "empty") {
    return null;
  }
  if (check.linked) {
    return (
      <Chip
        tone="info"
        icon="link"
        title="Each loaded record names the one before it as its previous hash. Hashes are not recomputed in the browser."
      >
        Hash links unbroken · records {check.oldestSequence.toLocaleString("en-GB")}–
        {check.newestSequence.toLocaleString("en-GB")} of {headSequence.toLocaleString("en-GB")}
      </Chip>
    );
  }
  return (
    <Chip tone="danger" icon="link_off">
      Chain broken at record {check.brokenAtSequence.toLocaleString("en-GB")}
    </Chip>
  );
}

/** The audit log page (design `luigi_audit_log`, `luigi_audit_log_mobile`, brief 4.24). */
export function AuditLogView() {
  // The cursors of the pages shown before this one; the last is the current page's cursor.
  const [cursors, setCursors] = useState<(number | null)[]>([null]);
  const cursor = cursors[cursors.length - 1] ?? null;
  const auditQuery = useApiQuery("/audit", { query: { cursor, limit: auditPageSize } });
  const [filter, setFilter] = useState(emptyAuditFilter);
  const [openRecord, setOpenRecord] = useState<AuditRecord | undefined>(undefined);

  const records = auditQuery.data?.records ?? [];
  const headSequence = auditQuery.data?.head_sequence ?? 0;
  const nextCursor = auditQuery.data?.next_cursor ?? null;
  const visibleRecords = filterAuditRecords(records, filter);

  let body;
  if (auditQuery.isError) {
    body = (
      <QueryProblem
        subject="The audit log"
        error={auditQuery.error}
        requiredRole="admin"
        capability="read the audit log"
        onRetry={() => {
          void auditQuery.refetch();
        }}
      />
    );
  } else if (auditQuery.data === undefined) {
    body = <Skeleton label="Loading the audit log" className="h-64 w-full" />;
  } else if (records.length === 0) {
    body = (
      <EmptyState
        icon="history"
        title="No audit records yet"
        description="Luigi records every run start, abort, live dry run, target check and evidence view here, with who did it and what the safety policy decided."
      />
    );
  } else {
    body = (
      <>
        <AuditFilters filter={filter} actions={distinctActions(records)} onChange={setFilter} />
        <p aria-live="polite" className="text-label-sm text-on-surface-variant">
          Showing {visibleRecords.length.toLocaleString("en-GB")} of{" "}
          {records.length.toLocaleString("en-GB")} records on this page
          {nextCursor === null ? "" : "; older records are on the next pages"}.
        </p>
        {visibleRecords.length === 0 ? (
          <EmptyState
            icon="filter_alt_off"
            title="No records match these filters"
            description="Change or clear the filters to see more records."
            action={{
              label: "Clear filters",
              onAction: () => {
                setFilter(emptyAuditFilter);
              },
            }}
          />
        ) : (
          <AuditLog records={visibleRecords} onShowDetails={setOpenRecord} />
        )}
        <div className="flex flex-wrap items-center gap-sm">
          {cursors.length > 1 && (
            <Button
              icon="expand_less"
              onClick={() => {
                setCursors((previous) => previous.slice(0, -1));
              }}
            >
              Newer records
            </Button>
          )}
          {nextCursor !== null && (
            <Button
              icon="expand_more"
              onClick={() => {
                setCursors((previous) => [...previous, nextCursor]);
              }}
            >
              Older records
            </Button>
          )}
        </div>
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="Audit log"
        job="Tamper-evident (hash-chained) record of every action and safety decision."
        actions={<ChainIndicator records={records} headSequence={headSequence} />}
      />
      <Panel>
        {body}
        {isAuditFilterActive(filter) && records.length > 0 && visibleRecords.length > 0 && (
          <Button
            variant="ghost"
            className="self-start"
            onClick={() => {
              setFilter(emptyAuditFilter);
            }}
          >
            Clear filters
          </Button>
        )}
      </Panel>
      <AuditRecordDetails
        record={openRecord}
        onClose={() => {
          setOpenRecord(undefined);
        }}
      />
    </>
  );
}
