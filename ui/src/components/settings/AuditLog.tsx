"use client";

import type { ReactNode } from "react";

import { LocalTime } from "@/components/local-time/LocalTime";
import { Chip, type ChipTone } from "@/design-system/chip/Chip";
import { Drawer, DrawerClose } from "@/design-system/drawer/Drawer";

import {
  describeActor,
  describeSafetyDecision,
  shortHash,
  type AuditRecord,
  type SafetyDecisionSummary,
} from "./audit-format";

const resultTones: Record<SafetyDecisionSummary["result"], ChipTone> = {
  allowed: "info",
  blocked: "attention",
  "not-evaluated": "neutral",
  unknown: "neutral",
};

const resultIcons: Record<SafetyDecisionSummary["result"], string> = {
  allowed: "check_circle",
  blocked: "block",
  "not-evaluated": "remove",
  unknown: "help",
};

function SafetyResultChip({ decision }: { decision: unknown }) {
  const summary = describeSafetyDecision(decision);
  return (
    <Chip tone={resultTones[summary.result]} icon={resultIcons[summary.result]}>
      {summary.label}
    </Chip>
  );
}

/** Props of {@link AuditLog}. */
export interface AuditLogProps {
  /** Records newest first, as `GET /audit` returns them. */
  records: AuditRecord[];
  /** Opens the details of one record. */
  onShowDetails: (record: AuditRecord) => void;
}

const cellClassName = "px-md py-sm";
const monoCellClassName = "px-md py-sm font-mono text-mono-sm";

/**
 * The audit records of `luigi_audit_log`: a table from 768 px, cards below
 * (`luigi_audit_log_mobile`). Times are local with UTC on hover (ADR-0043).
 */
export function AuditLog({ records, onShowDetails }: AuditLogProps) {
  return (
    <>
      <div
        // Focusable so keyboard users can scroll it sideways (axe scrollable-region-focusable).
        tabIndex={0}
        role="region"
        aria-label="Audit records"
        className="hidden w-full overflow-x-auto rounded border border-outline md:block"
      >
        <table className="w-full border-collapse text-left">
          <caption className="sr-only">Audit records, newest first</caption>
          <thead className="border-b border-outline bg-surface-container-high">
            <tr>
              {["#", "Time (local)", "Actor", "Action", "Object", "Safety", "Entry hash", ""].map(
                (header, index) => (
                  <th
                    key={header === "" ? `column-${index.toString()}` : header}
                    scope="col"
                    className="px-md py-sm text-label-sm text-on-surface-variant"
                  >
                    {header === "" ? <span className="sr-only">Details</span> : header}
                  </th>
                ),
              )}
            </tr>
          </thead>
          <tbody className="divide-y divide-outline text-body-md tabular-nums">
            {records.map((record) => (
              <tr key={record.sequence}>
                <td className={`${cellClassName} text-on-surface-variant`}>{record.sequence}</td>
                <td className={`${cellClassName} whitespace-nowrap text-on-surface-variant`}>
                  <LocalTime utc={record.occurred_at} />
                </td>
                <td className={cellClassName}>{describeActor(record.actor)}</td>
                <td className={monoCellClassName}>{record.action}</td>
                <td className={`${monoCellClassName} break-all`}>{record.target}</td>
                <td className={cellClassName}>
                  <SafetyResultChip decision={record.safety_decision} />
                </td>
                <td
                  className={`${monoCellClassName} text-on-surface-variant`}
                  title={record.entry_hash}
                >
                  {shortHash(record.entry_hash)}
                </td>
                <td className={cellClassName}>
                  <button
                    type="button"
                    onClick={() => {
                      onShowDetails(record);
                    }}
                    aria-label={`Details of record ${record.sequence.toString()}`}
                    className="text-label-lg text-telemetry-blue hover:underline"
                  >
                    Details
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <ul aria-label="Audit records" className="flex flex-col gap-sm tabular-nums md:hidden">
        {records.map((record) => (
          <li key={record.sequence}>
            <button
              type="button"
              onClick={() => {
                onShowDetails(record);
              }}
              className="flex w-full flex-col gap-xs rounded-md border border-outline bg-surface-container p-md text-left"
            >
              <span className="flex items-center justify-between gap-sm">
                <span className="font-mono text-mono-sm text-on-surface">{record.action}</span>
                <span className="text-label-sm text-on-surface-variant">
                  <LocalTime utc={record.occurred_at} />
                </span>
              </span>
              <span className="text-label-sm text-on-surface-variant">
                #{record.sequence} · {describeActor(record.actor)} ·{" "}
                <span className="break-all font-mono">{record.target}</span>
              </span>
              <SafetyResultChip decision={record.safety_decision} />
            </button>
          </li>
        ))}
      </ul>
    </>
  );
}

/** Props of {@link AuditRecordDetails}. */
export interface AuditRecordDetailsProps {
  /** The record to show; `undefined` closes the drawer. */
  record: AuditRecord | undefined;
  onClose: () => void;
}

function DetailRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-xs py-sm">
      <dt className="text-label-sm text-on-surface-variant">{label}</dt>
      <dd className="break-all text-body-md text-on-surface">{children}</dd>
    </div>
  );
}

/**
 * Every field of one audit record in a side drawer (design brief 4.24 "Details drawer"). The
 * details are Luigi's own structured data, shown as plain text.
 */
export function AuditRecordDetails({ record, onClose }: AuditRecordDetailsProps) {
  const summary = describeSafetyDecision(record?.safety_decision);
  return (
    <Drawer
      open={record !== undefined}
      // The drawer has no trigger inside it, so the only change Radix reports is closing.
      onOpenChange={onClose}
      title={record === undefined ? "Audit record" : `Audit record ${record.sequence.toString()}`}
    >
      {record !== undefined && (
        <dl className="flex flex-col divide-y divide-outline px-lg pb-lg">
          <DetailRow label="Time">
            <LocalTime utc={record.occurred_at} />
          </DetailRow>
          <DetailRow label="Actor">{describeActor(record.actor)}</DetailRow>
          <DetailRow label="Action">
            <span className="font-mono text-mono-md">{record.action}</span>
          </DetailRow>
          <DetailRow label="Object">
            <span className="font-mono text-mono-md">{record.target}</span>
          </DetailRow>
          <DetailRow label="Safety decision">
            {summary.label}
            {summary.violations.length > 0 && (
              <ul className="list-disc pl-lg text-on-surface-variant">
                {summary.violations.map((violation) => (
                  <li key={violation}>{violation}</li>
                ))}
              </ul>
            )}
          </DetailRow>
          <DetailRow label="Details">
            <pre className="whitespace-pre-wrap font-mono text-mono-sm text-on-surface-variant">
              {JSON.stringify(record.details, null, 2)}
            </pre>
          </DetailRow>
          <DetailRow label="Audit ID">
            <span className="font-mono text-mono-sm">{record.audit_id}</span>
          </DetailRow>
          <DetailRow label="Entry hash">
            <span className="font-mono text-mono-sm">{record.entry_hash}</span>
          </DetailRow>
          <DetailRow label="Previous hash">
            <span className="font-mono text-mono-sm">{record.previous_hash}</span>
          </DetailRow>
          <div className="pt-md">
            <DrawerClose className="inline-flex h-9 items-center rounded-full border border-outline bg-surface-container px-lg text-label-lg text-on-surface hover:bg-surface-container-high">
              Close
            </DrawerClose>
          </div>
        </dl>
      )}
    </Drawer>
  );
}
