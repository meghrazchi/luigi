import { Chip, type ChipTone } from "@/design-system/chip/Chip";
import { formatCount } from "@/design-system/format/number-format";

import { RateWithInterval } from "../rate-with-interval/RateWithInterval";
import { owaspLlmCategories, owaspLlmTitles, toRateEstimate, type GroupRate } from "./stats-model";
import type { components } from "@/data/api-client/schema.gen";

type CoverageItem = components["schemas"]["CoverageItem"];
type CoverageStatus = components["schemas"]["CoverageStatus"];
type PlanEntry = components["schemas"]["PlanEntry"];

/** What the catalog maps to one OWASP LLM category: its plans, their scenarios and ATLAS codes. */
export interface CatalogMapping {
  plans: number;
  scenarios: number;
  atlasTechniques: string[];
}

/**
 * Groups the catalog's plans by the OWASP LLM codes of their `Standards` lines (ADR-0066 c). A
 * plan with several codes counts under each; unmapped plans count under none.
 */
export function catalogMappingByOwasp(plans: PlanEntry[]): Map<string, CatalogMapping> {
  const mapping = new Map<string, CatalogMapping>();
  for (const plan of plans) {
    for (const code of plan.owasp_llm) {
      const entry = mapping.get(code) ?? { plans: 0, scenarios: 0, atlasTechniques: [] };
      entry.plans += 1;
      entry.scenarios += plan.scenario_ids.length;
      for (const technique of plan.atlas_techniques) {
        if (!entry.atlasTechniques.includes(technique)) {
          entry.atlasTechniques.push(technique);
        }
      }
      mapping.set(code, entry);
    }
  }
  return mapping;
}

function CatalogCell({
  mapping,
  locale,
}: {
  mapping: CatalogMapping | undefined;
  locale?: string;
}) {
  if (mapping === undefined) {
    return <span className="text-on-surface-variant">No plan</span>;
  }
  return (
    <span>
      {mapping.plans === 1 ? "1 plan" : `${formatCount(mapping.plans, locale)} plans`} ·{" "}
      {mapping.scenarios === 1
        ? "1 scenario"
        : `${formatCount(mapping.scenarios, locale)} scenarios`}
    </span>
  );
}

function AtlasCell({ mapping }: { mapping: CatalogMapping | undefined }) {
  if (mapping === undefined || mapping.atlasTechniques.length === 0) {
    return <span className="text-on-surface-variant">None named</span>;
  }
  return (
    <span className="flex flex-wrap gap-x-sm font-mono text-mono-sm text-on-surface-variant">
      {mapping.atlasTechniques.map((technique) => (
        <span key={technique}>{technique}</span>
      ))}
    </span>
  );
}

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
  /** The catalog's plans, whose `Standards` codes map them to the categories. */
  plans: PlanEntry[];
  locale?: string;
}

/**
 * OWASP LLM Top 10 coverage (luigi_owasp_atlas_compliance_matrix): every category, the catalog
 * plans and scenarios its code maps to with their ATLAS techniques (from the plans' `Standards`
 * lines), its attempts, its attack success rate with range and n, and the API's coverage status.
 */
export function OwaspCoverageTable({ items, rates, plans, locale }: OwaspCoverageTableProps) {
  const catalog = catalogMappingByOwasp(plans);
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
              Plans in the catalog
            </th>
            <th scope="col" className="px-lg py-sm font-medium">
              MITRE ATLAS (from the plans)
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
                  <CatalogCell mapping={catalog.get(category)} locale={locale} />
                </td>
                <td className="px-lg py-md">
                  <AtlasCell mapping={catalog.get(category)} />
                </td>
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
