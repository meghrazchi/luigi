"use client";

import { lazy, Suspense } from "react";

import { StatisticalGuide } from "@/components/help/StatisticalGuide";
import { PageHeader } from "@/components/page-header/PageHeader";
import { useApiQuery } from "@/data/api-session/ApiSessionProvider";
import { Panel } from "@/design-system/panel/Panel";
import { Skeleton } from "@/design-system/skeleton/Skeleton";

// The glossary's 90 terms load after the page, to keep the first load in budget (ADR-0014).
const Glossary = lazy(() =>
  import("@/components/help/Glossary").then((module) => ({ default: module.Glossary })),
);

const shortcuts = [
  { keys: "Ctrl+K / Cmd+K", action: "Open the command palette: go to any page or an active run" },
  { keys: "↑ ↓", action: "Move through the palette's results" },
  { keys: "Enter", action: "Open the chosen result" },
  { keys: "Esc", action: "Close the palette, a drawer or a dialog" },
  { keys: "Tab", action: "First press: “Skip to content”" },
];

function AboutLuigi() {
  const versionQuery = useApiQuery("/version");
  const version = versionQuery.data;
  return (
    <dl className="grid grid-cols-1 gap-md text-body-md sm:grid-cols-2">
      <div>
        <dt className="text-label-sm text-on-surface-variant">Version</dt>
        <dd className="text-on-surface">
          {version === undefined
            ? versionQuery.isError
              ? "Not available: the server did not answer"
              : "Loading…"
            : `Luigi ${version.luigi_version} · API ${version.api_version}`}
        </dd>
      </div>
      <div>
        <dt className="text-label-sm text-on-surface-variant">Licence</dt>
        <dd className="text-on-surface">MIT</dd>
      </div>
      <div>
        <dt className="text-label-sm text-on-surface-variant">Terms of use</dt>
        <dd className="text-on-surface">
          Test only systems you own or are authorized in writing to test (
          <span className="font-mono text-mono-sm">TERMS.md</span>).
        </dd>
      </div>
      <div>
        <dt className="text-label-sm text-on-surface-variant">Security policy</dt>
        <dd className="text-on-surface">
          Report a vulnerability in Luigi as{" "}
          <span className="font-mono text-mono-sm">SECURITY.md</span> describes.
        </dd>
      </div>
    </dl>
  );
}

/** Help and glossary (design `luigi_glossary_statistical_guide`, brief 4.28). */
export function HelpView() {
  return (
    <>
      <PageHeader
        title="Help and glossary"
        job="Plain-language definitions for every metric, verdict and confidence range in Luigi."
      />
      <section aria-labelledby="statistical-guide" className="flex flex-col gap-md">
        <h2 id="statistical-guide" className="font-title text-title-md text-on-surface">
          What the numbers mean
        </h2>
        <StatisticalGuide />
      </section>
      <div className="grid grid-cols-1 items-start gap-lg lg:grid-cols-12">
        <Panel title="Glossary" className="lg:col-span-7">
          <Suspense fallback={<Skeleton label="Loading the glossary" className="h-96 w-full" />}>
            <Glossary />
          </Suspense>
        </Panel>
        <div className="flex flex-col gap-lg lg:col-span-5">
          <Panel title="Keyboard shortcuts">
            <dl className="divide-y divide-outline text-body-md">
              {shortcuts.map((shortcut) => (
                <div key={shortcut.keys} className="flex items-start justify-between gap-md py-sm">
                  <dt>
                    <kbd className="rounded-sm border border-outline bg-surface-container-high px-sm py-0.5 font-mono text-mono-sm text-on-surface">
                      {shortcut.keys}
                    </kbd>
                  </dt>
                  <dd className="text-right text-on-surface-variant">{shortcut.action}</dd>
                </div>
              ))}
            </dl>
          </Panel>
          <Panel title="About Luigi">
            <AboutLuigi />
          </Panel>
        </div>
      </div>
    </>
  );
}
