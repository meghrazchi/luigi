"use client";

import { useRouter } from "next/navigation";

import { ButtonLink } from "@/components/catalog/button-link/ButtonLink";
import { CatalogSectionSwitch } from "@/components/catalog/catalog-section-switch/CatalogSectionSwitch";
import { PageHeader } from "@/components/page-header/PageHeader";
import { FixtureList } from "@/components/targets/fixture-list/FixtureList";
import { LiveTargetTable } from "@/components/targets/live-target-table/LiveTargetTable";
import { useApiQuery } from "@/data/api-session/ApiSessionProvider";
import { Panel } from "@/design-system/panel/Panel";
import { Skeleton } from "@/design-system/skeleton/Skeleton";
import { EmptyState, ErrorState } from "@/design-system/state-block/StateBlock";

import { LiveOffNotice } from "../_catalog-targets/LiveOffNotice";
import { ProblemState } from "../_catalog-targets/ProblemState";

const addAppHref = "/targets/new/";

function LiveTargets() {
  const router = useRouter();
  const targets = useApiQuery("/targets");
  if (targets.isError) {
    return (
      <ProblemState
        title="The live targets could not be read"
        error={targets.error}
        onRetry={() => void targets.refetch()}
      />
    );
  }
  if (targets.data === undefined) {
    return <Skeleton label="Loading live targets" className="h-48 w-full" />;
  }
  if (targets.data.scope_problem !== null) {
    return (
      <ErrorState
        title="The scope file cannot be used"
        reason={`${targets.data.scope_file}: ${targets.data.scope_problem}`}
        fix="Ask an admin to fix the scope file; until then no live target is listed."
      />
    );
  }
  return (
    <>
      <p className="text-label-sm text-on-surface-variant">
        Scope file: <span className="font-mono">{targets.data.scope_file}</span>
      </p>
      <LiveTargetTable
        targets={targets.data.targets}
        emptyState={
          <EmptyState
            title="No apps yet"
            description="Add your staging app to test it with the safe, read-only tests first. You'll need a written authorization, an admin to add it to the scope file, two test accounts and a budget."
            action={{
              label: "Add an app",
              onAction: () => {
                router.push(addAppHref);
              },
            }}
          />
        }
      />
      {targets.data.targets
        .filter((target) => target.configuration_problem !== null)
        .map((target) => (
          <p key={target.target_id} role="note" className="text-label-sm text-rust-terracotta">
            <span className="font-mono">{target.target_id}</span>: {target.configuration_problem}
          </p>
        ))}
    </>
  );
}

/** What Luigi tests against: the built-in fixture apps and the team's own apps. */
export function TargetsView() {
  return (
    <>
      <PageHeader
        title="Targets"
        job="What Luigi tests against: built-in apps and our own apps."
        actions={
          <ButtonLink href={addAppHref} variant="primary" icon="add">
            Add app
          </ButtonLink>
        }
      />
      <CatalogSectionSwitch current="targets" />
      <LiveOffNotice />
      <div className="grid grid-cols-1 gap-lg lg:grid-cols-12">
        <Panel
          title="Built-in test apps (sandbox fixtures)"
          description="Sandbox runs use these apps on the host loopback; nothing leaves this machine."
          className="lg:col-span-5"
        >
          <FixtureList />
        </Panel>
        <Panel
          title="Your apps (live)"
          description="Apps of the scope file. Live runs are planned here and confirmed in the CLI."
          className="lg:col-span-7"
        >
          <LiveTargets />
        </Panel>
      </div>
    </>
  );
}
