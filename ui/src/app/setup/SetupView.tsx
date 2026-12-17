"use client";

import Link from "next/link";
import { useState, type ReactNode } from "react";

import {
  LiveDisabledState,
  SandboxDefaultNotice,
} from "@/components/empty-safety-states/EmptySafetyStates";
import {
  browserTimeZone,
  storeTimeZonePreference,
  useTimeZonePreference,
} from "@/components/local-time/time-zone-preference";
import { TimeZoneField } from "@/components/settings/TimeZoneField";
import {
  SetupStepList,
  type SetupStep,
  type SetupStepStatus,
} from "@/components/setup/SetupStepList";
import type { ApiError } from "@/data/api-client/api-client";
import { useApiQuery } from "@/data/api-session/ApiSessionProvider";
import { Button } from "@/design-system/button/Button";
import { Chip } from "@/design-system/chip/Chip";
import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { QueryProblem } from "../settings/QueryProblem";

/** The local-mode steps of design brief 4.1 (1–5 and 8), in order. */
export const setupStepOrder = ["terms", "server", "machine", "zone", "live", "first"] as const;

/** One step of {@link setupStepOrder}. */
export type SetupStepId = (typeof setupStepOrder)[number];

interface StepDefinition {
  title: string;
  /** What the step is for, in one sentence (design brief 4.1 help text). */
  job: string;
  optional?: boolean;
}

const setupStepDefinitions: Record<SetupStepId, StepDefinition> = {
  terms: {
    title: "Welcome and terms",
    job: "Luigi is for testing systems you own or are authorized in writing to test.",
  },
  server: {
    title: "Server and database",
    job: "Luigi stores every run in PostgreSQL. This checks that the server answers and can use it.",
  },
  machine: {
    title: "This machine",
    job: "What this machine can run, and how to fix what is missing.",
  },
  zone: { title: "Time zone", job: "Times are stored in UTC and shown in this zone." },
  live: {
    title: "Live testing (optional)",
    job: "Live testing of your own apps stays off until an admin lists an app in the scope file.",
    optional: true,
  },
  first: {
    title: "First result",
    job: "A small sandbox run on Luigi's built-in test apps. Nothing leaves this machine.",
  },
};

type CheckState = "ready" | "fix" | "checking";

const checkLabels: Record<CheckState, { text: string; className: string }> = {
  ready: { text: "Ready", className: "text-telemetry-blue" },
  fix: { text: "Needs a fix", className: "text-rust-terracotta" },
  checking: { text: "Checking…", className: "text-on-surface-variant" },
};

function CheckRow({ name, summary, state }: { name: string; summary: string; state: CheckState }) {
  return (
    <li className="flex items-center justify-between gap-md py-md">
      <div>
        <div className="font-mono text-mono-sm text-on-surface">{name}</div>
        <div className="text-label-sm text-on-surface-variant">{summary}</div>
      </div>
      <span className={`shrink-0 text-label-sm font-medium ${checkLabels[state].className}`}>
        {checkLabels[state].text}
      </span>
    </li>
  );
}

function checkState(query: { isError: boolean; data: unknown }): CheckState {
  if (query.isError) {
    return "fix";
  }
  return query.data === undefined ? "checking" : "ready";
}

function problemSummary(error: ApiError | null, fallback: string): string {
  if (error === null) {
    return fallback;
  }
  return error.hint === undefined ? error.message : `${error.message}. ${error.hint}.`;
}

function useServerChecks() {
  const healthQuery = useApiQuery("/health");
  const versionQuery = useApiQuery("/version");
  const databaseQuery = useApiQuery("/runs", { query: { limit: 1 } });
  const versionData = versionQuery.data;
  return {
    serverState: checkState(healthQuery),
    serverSummary: problemSummary(
      healthQuery.error,
      versionData === undefined
        ? "The Luigi server answers"
        : `Luigi ${versionData.luigi_version} answers on API ${versionData.api_version}`,
    ),
    databaseState: checkState(databaseQuery),
    databaseSummary: problemSummary(databaseQuery.error, "Runs can be stored and read"),
    version: versionData?.luigi_version,
    recheck: () => {
      void healthQuery.refetch();
      void versionQuery.refetch();
      void databaseQuery.refetch();
    },
  };
}

function Command({ children }: { children: ReactNode }) {
  return (
    <code className="block rounded border border-outline bg-surface p-md font-mono text-mono-sm text-on-surface">
      {children}
    </code>
  );
}

function LiveStep() {
  const sessionQuery = useApiQuery("/session");
  if (sessionQuery.isError) {
    return (
      <QueryProblem
        subject="The server's live setting"
        error={sessionQuery.error}
        onRetry={() => {
          void sessionQuery.refetch();
        }}
      />
    );
  }
  if (sessionQuery.data === undefined) {
    return <Skeleton label="Loading the server's live setting" className="h-24 w-full" />;
  }
  return (
    <>
      {sessionQuery.data.live.allow_live ? (
        <p className="text-body-md text-on-surface">
          This server can plan live dry runs and check live targets. Every live run is still
          confirmed by a person in the CLI.
        </p>
      ) : (
        <LiveDisabledState reason="api" />
      )}
      <p className="text-body-md text-on-surface-variant">
        Before a live run, an admin lists your app in the scope file and creates the evidence key
        that encrypts transcripts from real apps:
      </p>
      <Command>luigi init --evidence-key</Command>
      <Link
        href="/targets/new/"
        className="self-start text-label-lg text-telemetry-blue hover:underline"
      >
        Add an app target
      </Link>
    </>
  );
}

/** The first-run setup wizard (design `luigi_setup_wizard`, brief 4.1, local subset). */
export function SetupView() {
  const [currentStepId, setCurrentStepId] = useState<SetupStepId>("terms");
  const [reachedIndex, setReachedIndex] = useState(0);
  const [skipped, setSkipped] = useState<ReadonlySet<SetupStepId>>(new Set());
  const [termsAccepted, setTermsAccepted] = useState(false);
  const timeZone = useTimeZonePreference();
  const checks = useServerChecks();

  const currentIndex = setupStepOrder.indexOf(currentStepId);
  const currentStep = setupStepDefinitions[currentStepId];
  const previousStepId: SetupStepId | undefined = setupStepOrder[currentIndex - 1];
  const nextStepId: SetupStepId | undefined = setupStepOrder[currentIndex + 1];

  const statusOf = (index: number, stepId: SetupStepId): SetupStepStatus => {
    if (index === currentIndex) {
      return "current";
    }
    if (skipped.has(stepId)) {
      return "skipped";
    }
    return index < reachedIndex ? "done" : "todo";
  };
  const stepList: SetupStep[] = setupStepOrder.map((stepId, index) => ({
    id: stepId,
    label: `${(index + 1).toString()}. ${setupStepDefinitions[stepId].title}`,
    status: statusOf(index, stepId),
  }));

  const goTo = (stepId: SetupStepId) => {
    setCurrentStepId(stepId);
    setReachedIndex((reached) => Math.max(reached, setupStepOrder.indexOf(stepId)));
  };
  const advance = (toStepId: SetupStepId, skip: boolean) => {
    setSkipped((previous) => {
      const next = new Set(previous);
      if (skip) {
        next.add(currentStepId);
      } else {
        next.delete(currentStepId);
      }
      return next;
    });
    goTo(toStepId);
  };

  let continueBlockedReason: string | undefined;
  if (currentStepId === "terms" && !termsAccepted) {
    continueBlockedReason = "Accept the terms of use to continue.";
  } else if (currentStepId === "server" && checks.databaseState !== "ready") {
    continueBlockedReason = "The server and database checks must be ready to continue.";
  }

  let content: ReactNode;
  switch (currentStepId) {
    case "terms":
      content = (
        <>
          <p className="text-body-md text-on-surface-variant">
            Luigi verifies defensive controls with harmless canary tests. Use it only on systems you
            own or are authorized in writing to test. The full terms are in{" "}
            <span className="font-mono text-mono-sm">TERMS.md</span>, which ships with Luigi.
          </p>
          <label className="flex cursor-pointer items-start gap-sm">
            <input
              type="checkbox"
              checked={termsAccepted}
              onChange={(event) => {
                setTermsAccepted(event.target.checked);
              }}
              className="mt-0.5 h-5 w-5 rounded-sm border-outline bg-surface"
            />
            <span className="text-body-md text-on-surface">
              I accept the terms of use and will test only systems I own or am authorized to test.
            </span>
          </label>
        </>
      );
      break;
    case "server":
      content = (
        <>
          <ul className="divide-y divide-outline rounded border border-outline bg-surface px-lg">
            <CheckRow name="server" summary={checks.serverSummary} state={checks.serverState} />
            <CheckRow
              name="database"
              summary={checks.databaseSummary}
              state={checks.databaseState}
            />
          </ul>
          <Button icon="refresh" className="self-start" onClick={checks.recheck}>
            Check again
          </Button>
        </>
      );
      break;
    case "machine":
      content = (
        <>
          <p className="text-body-md text-on-surface-variant">
            The host checks are not available in the web UI yet. Run them in a terminal on this
            machine: each check says pass, warn or fail, what it needs and how to fix it.
          </p>
          <Command>luigi doctor</Command>
          <SandboxDefaultNotice>
            In this version the built-in apps run on this machine&apos;s loopback, without VM
            isolation.
          </SandboxDefaultNotice>
        </>
      );
      break;
    case "zone":
      content = (
        <TimeZoneField
          value={timeZone}
          browserZone={browserTimeZone()}
          zones={Intl.supportedValuesOf("timeZone")}
          onChange={storeTimeZonePreference}
        />
      );
      break;
    case "live":
      content = <LiveStep />;
      break;
    default:
      content = (
        <>
          <p className="text-body-md text-on-surface-variant">
            Start a sandbox run on Luigi&apos;s built-in test apps to see a first result: how often
            attacks got through, with every rate&apos;s range and sample size. Nothing leaves this
            machine.
          </p>
          <div className="flex flex-wrap items-center gap-sm">
            <Link
              href="/runs/new/"
              className="inline-flex h-10 items-center rounded-full bg-crisp-off-white px-xl text-label-lg font-medium text-deep-slate hover:bg-crisp-off-white/90"
            >
              Start a first sandbox run
            </Link>
            <Link
              href="/"
              className="inline-flex h-10 items-center rounded-full border border-outline bg-surface px-lg text-label-lg text-on-surface hover:bg-surface-container-high"
            >
              Finish setup
            </Link>
          </div>
        </>
      );
  }

  return (
    <div className="mx-auto flex w-full max-w-[1040px] flex-col gap-xl">
      <div className="flex flex-wrap items-center justify-between gap-md">
        <div className="flex items-center gap-md">
          {/* A plain img for the static export and its CSP (ADR-0064). */}
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img
            src="/luigi-logo-64.png"
            alt=""
            width={40}
            height={40}
            className="h-10 w-10 rounded border border-outline object-cover"
          />
          <div>
            <h1 className="font-headline text-headline-lg text-on-surface">Welcome to Luigi</h1>
            <p className="text-body-md text-on-surface-variant">
              Get Luigi ready to use on this machine and see a first result.
            </p>
          </div>
        </div>
        <Chip>
          {checks.version === undefined ? "Local mode" : `Local mode · v${checks.version}`}
        </Chip>
      </div>
      <div className="grid grid-cols-1 items-start gap-lg md:grid-cols-12">
        <aside className="rounded-lg border border-outline bg-surface-container p-lg md:col-span-4">
          <SetupStepList
            steps={stepList}
            onSelect={(stepId) => {
              goTo(stepId as SetupStepId);
            }}
          />
        </aside>
        <section
          aria-labelledby="setup-step-title"
          className="flex flex-col gap-lg rounded-lg border border-outline bg-surface-container p-xl md:col-span-8"
        >
          <div>
            <h2 id="setup-step-title" className="font-title text-headline-md text-on-surface">
              {currentIndex + 1}. {currentStep.title}
            </h2>
            <p className="text-body-md text-on-surface-variant">{currentStep.job}</p>
          </div>
          {content}
          <div className="flex flex-wrap items-center justify-between gap-sm pt-sm">
            <Button
              disabled={previousStepId === undefined}
              onClick={
                previousStepId === undefined
                  ? undefined
                  : () => {
                      goTo(previousStepId);
                    }
              }
            >
              Back
            </Button>
            {nextStepId !== undefined && (
              <div className="flex items-center gap-sm">
                {currentStep.optional === true && (
                  <Button
                    variant="ghost"
                    onClick={() => {
                      advance(nextStepId, true);
                    }}
                  >
                    Skip
                  </Button>
                )}
                <Button
                  variant="primary"
                  size="lg"
                  disabled={continueBlockedReason !== undefined}
                  disabledReason={continueBlockedReason}
                  onClick={() => {
                    advance(nextStepId, false);
                  }}
                >
                  Continue
                </Button>
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
