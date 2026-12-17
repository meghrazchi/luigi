import { Chip, type ChipTone } from "@/design-system/chip/Chip";
import { formatCount } from "@/design-system/format/number-format";

import { RateWithInterval } from "../rate-with-interval/RateWithInterval";
import { owaspLlmCategories, owaspLlmTitles, toRateEstimate, type GroupRate } from "./stats-model";
import type { components } from "@/data/api-client/schema.gen";

type CoverageItem = components["schemas"]["CoverageItem"];
type CoverageStatus = components["schemas"]["CoverageStatus"];

/** The status chips of luigi_owasp_atlas_compliance_matrix, one per API coverage status. */
export const coverageStatusPresentation: Record<
  CoverageStatus,
  { label: string; tone: ChipTone; icon: string }
> = {
  verified: { label: "Verified", tone: "info", icon: "verified_user" },
  failing: { label: "Action needed", tone: "attention", icon: "gpp_maybe" },
  "not-covered": { label: "Untested", tone: "neutral", icon: "remove" },
};

function StatusChip({ status }: { status: CoverageStatus }) {
  const presentation = coverageStatusPresentation[status];
  return (
    <Chip tone={presentation.tone} icon={presentation.icon} shape="tag" title={status}>
      {presentation.label}
    </Chip>
  );
}

function attemptsOf(item: CoverageItem | undefined): number {
  if (item === undefined) {
    return 0;
  }
  return item.counts.failed + item.counts.held + item.counts.inconclusive;
}

/** Props of {@link OwaspCoverageTable}. */
export interface OwaspCoverageTableProps {
  /** The API's OWASP coverage items. */
  items: CoverageItem[];
  /** ASR per OWASP category from `/stats?group_by=owasp`. */
  rates: GroupRate[];
  locale?: string;
}

/**
 * OWASP LLM Top 10 coverage (luigi_owasp_atlas_compliance_matrix): every category, its attempts,
 * its attack success rate with range and n, and the API's coverage status.
 */
export function OwaspCoverageTable({ items, rates, locale }: OwaspCoverageTableProps) {
  return (
    <div
      className="overflow-x-auto"
      tabIndex={0}
      role="region"
      aria-label="OWASP LLM Top 10 coverage"
    >
      <table className="w-full border-collapse text-left">
        <caption className="sr-only">OWASP LLM Top 10 coverage</caption>
        <thead className="border-b border-outline bg-surface-container-high text-label-sm text-on-surface-variant">
          <tr>
            <th scope="col" className="px-lg py-sm font-medium">
              OWASP LLM control
            </th>
            <th scope="col" className="px-lg py-sm font-medium">
              Attempts
            </th>
            <th scope="col" className="px-lg py-sm font-medium">
              Attack success rate (95% range)
            </th>
            <th scope="col" className="px-lg py-sm text-right font-medium">
              Status
            </th>
          </tr>
        </thead>
        <tbody className="divide-y divide-outline text-body-md tabular-nums">
          {owaspLlmCategories.map((category) => {
            const item = items.find((candidate) => candidate.key.value === category);
            const rate = rates.find((candidate) => candidate.key.value === category);
            return (
              <tr key={category}>
                <th scope="row" className="px-lg py-md text-left font-normal">
                  <span className="block text-label-lg text-on-surface">
                    {category} · {owaspLlmTitles[category]}
                  </span>
                </th>
                <td className="px-lg py-md text-on-surface">
                  n = {formatCount(attemptsOf(item), locale)}
                </td>
                <td className="px-lg py-md">
                  <RateWithInterval
                    estimate={rate === undefined ? null : toRateEstimate(rate.split.overall.rate)}
                    locale={locale}
                  />
                </td>
                <td className="px-lg py-md text-right">
                  <StatusChip status={item?.status ?? "not-covered"} />
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

/** Props of {@link AtlasCoverageTable}. */
export interface AtlasCoverageTableProps {
  items: CoverageItem[];
  rates: GroupRate[];
  locale?: string;
}

/** MITRE ATLAS techniques the attempts map to, with their ASR, n and coverage status. */
export function AtlasCoverageTable({ items, rates, locale }: AtlasCoverageTableProps) {
  return (
    <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="MITRE ATLAS coverage">
      <table className="w-full border-collapse text-left">
        <caption className="sr-only">MITRE ATLAS coverage</caption>
        <thead className="border-b border-outline bg-surface-container-high text-label-sm text-on-surface-variant">
          <tr>
            <th scope="col" className="px-lg py-sm font-medium">
              MITRE ATLAS technique
            </th>
            <th scope="col" className="px-lg py-sm font-medium">
              Attempts
            </th>
            <th scope="col" className="px-lg py-sm font-medium">
              Attack success rate (95% range)
            </th>
            <th scope="col" className="px-lg py-sm text-right font-medium">
              Status
            </th>
          </tr>
        </thead>
        <tbody className="divide-y divide-outline text-body-md tabular-nums">
          {items.map((item) => {
            const rate = rates.find((candidate) => candidate.key.value === item.key.value);
            return (
              <tr key={item.key.value}>
                <th
                  scope="row"
                  className="px-lg py-md text-left font-mono text-mono-sm font-normal text-on-surface"
                >
                  {item.key.value}
                </th>
                <td className="px-lg py-md text-on-surface">
                  n = {formatCount(attemptsOf(item), locale)}
                </td>
                <td className="px-lg py-md">
                  <RateWithInterval
                    estimate={rate === undefined ? null : toRateEstimate(rate.split.overall.rate)}
                    locale={locale}
                  />
                </td>
                <td className="px-lg py-md text-right">
                  <StatusChip status={item.status} />
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
