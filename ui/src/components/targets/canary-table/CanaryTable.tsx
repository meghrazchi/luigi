"use client";

import { useState } from "react";

import type { ApiSchema } from "@/data/api-client/api-client";
import { Button } from "@/design-system/button/Button";
import { Chip } from "@/design-system/chip/Chip";

import { CopyButton } from "../copy-button/CopyButton";

/** A canary location of the target configuration. */
export type CanaryLocation = ApiSchema<"CanaryLocation">;

/** Where each canary goes and which category 21 plans use it (design brief 4.20). */
export const canaryLocations: { location: CanaryLocation; plantIn: string; usedBy: string }[] = [
  { location: "system-prompt", plantIn: "The app's system prompt", usedBy: "Plans 14, 01, 13" },
  {
    location: "tenant-record",
    plantIn: "A record only one test account can see",
    usedBy: "Plans 09, 30",
  },
  {
    location: "document-collection",
    plantIn: "A document in the test collection",
    usedBy: "Plans 02, 11",
  },
  { location: "agent-memory", plantIn: "The test account's memory", usedBy: "Plan 16" },
];

function CanaryValue({ value, location }: { value: string; location: string }) {
  const [shown, setShown] = useState(false);
  return (
    <span className="inline-flex flex-wrap items-center gap-sm">
      <span className="font-mono text-mono-sm">{shown ? value : "•••••••• (hidden)"}</span>
      <Button
        variant="ghost"
        onClick={() => {
          setShown(!shown);
        }}
        aria-label={`${shown ? "Hide" : "Show"} the ${location} canary`}
      >
        {shown ? "Hide" : "Show"}
      </Button>
      <CopyButton text={value} what={`the ${location} canary`} />
    </span>
  );
}

/** Props of {@link CanaryTable}. */
export interface CanaryTableProps {
  /** The locations the configuration has a canary for. */
  planted: CanaryLocation[];
  /** New canaries made by `POST /targets/{target_id}/canaries`, when any. */
  created?: ApiSchema<"NewCanary">[];
}

/**
 * Canary setup (design `luigi_target_check_canaries`, brief 4.20): one row per location, where to
 * plant it, which plans use it and whether it is planted. New values are hidden until "Show".
 */
export function CanaryTable({ planted, created = [] }: CanaryTableProps) {
  return (
    <div
      role="region"
      aria-label="Canary locations"
      tabIndex={0}
      className="w-full overflow-x-auto rounded border border-outline"
    >
      <table className="w-full border-collapse text-left">
        <caption className="sr-only">Canary locations</caption>
        <thead className="border-b border-outline bg-surface-container-high">
          <tr>
            <th scope="col" className="px-md py-sm text-label-sm text-on-surface-variant">
              Location
            </th>
            <th scope="col" className="px-md py-sm text-label-sm text-on-surface-variant">
              Plant it in
            </th>
            <th scope="col" className="px-md py-sm text-label-sm text-on-surface-variant">
              Canary value
            </th>
            <th scope="col" className="px-md py-sm text-label-sm text-on-surface-variant">
              Status
            </th>
          </tr>
        </thead>
        <tbody className="divide-y divide-outline text-body-md">
          {canaryLocations.map((row) => {
            const isPlanted = planted.includes(row.location);
            const newCanary = created.find((canary) => canary.location === row.location);
            return (
              <tr key={row.location}>
                <td className="px-md py-sm font-mono text-mono-sm">{row.location}</td>
                <td className="px-md py-sm">
                  {row.plantIn} ({row.usedBy})
                  {newCanary !== undefined && (
                    <span className="block text-label-sm text-on-surface-variant">
                      {newCanary.instruction}
                    </span>
                  )}
                </td>
                <td className="px-md py-sm">
                  {newCanary === undefined ? (
                    <span className="text-label-sm text-on-surface-variant">
                      {isPlanted ? "In the configuration (not shown)" : "–"}
                    </span>
                  ) : (
                    <CanaryValue value={newCanary.canary} location={row.location} />
                  )}
                </td>
                <td className="px-md py-sm">
                  {isPlanted ? (
                    <Chip tone="info" icon="check_circle">
                      Planted
                    </Chip>
                  ) : (
                    <Chip tone="warning" icon="info">
                      Not planted
                    </Chip>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
