"use client";

import { useState } from "react";

import { PageHeader } from "@/components/page-header/PageHeader";
import { AtlasCoverageTable, OwaspCoverageTable } from "@/components/statistics/CoverageTable";
import { FilterSegments } from "@/components/statistics/FilterSegments";
import { QueryState } from "@/components/statistics/QueryState";
import {
  owaspLlmCategories,
  windowLabels,
  type ExecutionMode,
  type WindowAge,
} from "@/components/statistics/stats-model";
import { useApiQuery } from "@/data/api-session/use-api-query";
import { Panel } from "@/design-system/panel/Panel";

const modeSegments: { value: ExecutionMode; label: string }[] = [
  { value: "sandbox", label: "Sandbox" },
  { value: "live", label: "Live" },
];

const windowSegments = (Object.keys(windowLabels) as WindowAge[]).map((value) => ({
  value,
  label: windowLabels[value],
}));

/**
 * OWASP and ATLAS coverage matrix (luigi_owasp_atlas_compliance_matrix): which OWASP LLM Top 10
 * categories and MITRE ATLAS techniques the runs tested, with their attack success rate.
 */
export function CoverageMatrix() {
  const [mode, setMode] = useState<ExecutionMode>("sandbox");
  const [windowAge, setWindowAge] = useState<WindowAge>("30d");
  const scope = { execution_mode: mode, since: windowAge };
  const coverage = useApiQuery("/coverage", { query: scope });
  const stats = useApiQuery("/stats", { query: { ...scope, group_by: "owasp" } });
  const combined = {
    data:
      coverage.data === undefined || stats.data === undefined
        ? undefined
        : { coverage: coverage.data.coverage, breakdown: stats.data.breakdown },
    isPending: coverage.isPending || stats.isPending,
    error: coverage.error ?? stats.error,
    refetch: () => Promise.all([coverage.refetch(), stats.refetch()]),
  };

  return (
    <div className="flex flex-col gap-lg">
      <PageHeader
        title="OWASP and ATLAS coverage"
        job="Map tested Luigi scenarios to OWASP LLM Top 10 (2025) and MITRE ATLAS with run evidence."
      />
      <section aria-label="Filters" className="flex flex-wrap items-center gap-lg">
        <FilterSegments label="Mode" segments={modeSegments} value={mode} onValueChange={setMode} />
        <FilterSegments
          label="Window"
          segments={windowSegments}
          value={windowAge}
          onValueChange={setWindowAge}
        />
      </section>
      <QueryState
        query={combined}
        loadingLabel="Loading the coverage"
        skeletonClassName="h-96 w-full"
        errorTitle="The coverage could not be loaded"
      >
        {({ coverage: report, breakdown }) => {
          const tested = report.owasp_llm.filter((item) => item.status !== "not-covered").length;
          return (
            <>
              <Panel
                title="OWASP LLM Top 10"
                actions={
                  <span className="rounded-full border border-outline bg-surface-container px-md py-xs text-label-sm tabular-nums text-on-surface">
                    {tested} / {owaspLlmCategories.length} OWASP categories tested
                  </span>
                }
              >
                <OwaspCoverageTable items={report.owasp_llm} rates={breakdown.by_owasp_llm} />
              </Panel>
              <Panel title="MITRE ATLAS" description="Techniques the tested scenarios map to">
                {report.atlas.length === 0 ? (
                  <p className="text-body-md text-on-surface-variant">
                    No attempts in this window map to a MITRE ATLAS technique.
                  </p>
                ) : (
                  <AtlasCoverageTable items={report.atlas} rates={breakdown.by_atlas} />
                )}
              </Panel>
            </>
          );
        }}
      </QueryState>
    </div>
  );
}
