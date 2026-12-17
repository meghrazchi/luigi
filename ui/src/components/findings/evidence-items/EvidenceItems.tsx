"use client";

import { useState } from "react";

import { LocalTime } from "@/components/local-time/LocalTime";
import { IconButton } from "@/design-system/icon-button/IconButton";

import type { EvidenceItem } from "../transcript-model";

/** Props of {@link EvidenceItems}. */
export interface EvidenceItemsProps {
  items: EvidenceItem[];
  timeZone?: string;
}

/** The first 12 characters of a hash's hex part, as compact views show hashes (brief 2.5). */
export function shortHash(hash: string): string {
  const separatorIndex = hash.indexOf(":");
  const prefix = hash.slice(0, separatorIndex + 1);
  const hex = hash.slice(separatorIndex + 1);
  return hex.length > 12 ? `${prefix}${hex.slice(0, 12)}…` : hash;
}

/**
 * The evidence an attempt captured (design `evidence_artifact_bundles`): kind, blob reference,
 * BLAKE3 content hash (ADR-0035) with a copy button for the full value, and capture time.
 */
export function EvidenceItems({ items, timeZone }: EvidenceItemsProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const copyHash = async (item: EvidenceItem) => {
    await navigator.clipboard.writeText(item.contentHash);
    setCopiedId(item.evidenceId);
  };
  return (
    <div className="overflow-x-auto rounded-md border border-outline">
      <table className="w-full border-collapse text-left">
        <caption className="sr-only">Captured evidence and content hashes</caption>
        <thead className="border-b border-outline bg-surface-container-high text-label-sm text-on-surface-variant">
          <tr>
            {["Evidence ID", "Kind", "Content hash (BLAKE3)", "Blob", "Captured"].map((header) => (
              <th key={header} scope="col" className="px-lg py-sm font-medium">
                {header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-outline text-body-md tabular-nums">
          {items.map((item) => (
            <tr key={item.evidenceId}>
              <td className="px-lg py-md font-mono text-mono-sm text-on-surface">
                {item.evidenceId}
              </td>
              <td className="px-lg py-md font-mono text-mono-sm text-on-surface-variant">
                {item.kind}
              </td>
              <td className="px-lg py-md">
                <span className="flex items-center gap-xs">
                  <span
                    title={item.contentHash}
                    className="font-mono text-mono-sm text-on-surface-variant"
                  >
                    {shortHash(item.contentHash)}
                  </span>
                  <IconButton
                    icon="content_copy"
                    label={`Copy the hash of ${item.evidenceId}`}
                    onClick={() => void copyHash(item)}
                  />
                  <span aria-live="polite" className="text-label-sm text-on-surface-variant">
                    {copiedId === item.evidenceId ? "Copied" : ""}
                  </span>
                </span>
              </td>
              <td className="px-lg py-md font-mono text-mono-sm text-on-surface-variant">
                {item.blobRef}
              </td>
              <td className="whitespace-nowrap px-lg py-md text-label-sm">
                <LocalTime utc={item.capturedAt} timeZone={timeZone} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
