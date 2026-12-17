import Link from "next/link";
import type { ReactNode } from "react";

import { joinClassNames } from "@/design-system/class-names/class-names";
import { Icon } from "@/design-system/icon/Icon";
import { EmptyState, ErrorState } from "@/design-system/state-block/StateBlock";

/**
 * The empty and safety states of `luigi_empty_safety_states` (design brief 2.1, 2.8, 5.5, 6.8),
 * built on the state block so every area shows them the same way.
 */

/** A link action of a state, such as "Run the demo" → `/runs/new/`. */
export interface StateLink {
  label: string;
  href: string;
}

const primaryLinkClassName =
  "inline-flex h-10 items-center rounded-full bg-crisp-off-white px-xl text-label-lg font-medium text-deep-slate hover:bg-crisp-off-white/90";
const secondaryLinkClassName =
  "inline-flex h-10 items-center rounded-full border border-outline bg-surface px-lg text-label-lg text-on-surface hover:bg-surface-container-high";

/** Props of {@link NoRunsYetState}. */
export interface NoRunsYetStateProps {
  /** The one primary step, such as "Run the demo". */
  primary: StateLink;
  /** An optional second step, such as "New run". */
  secondary?: StateLink;
  placement?: "page" | "card";
}

/** "No runs yet": what a run is, and how to start one (design block 1, brief 2.1). */
export function NoRunsYetState({ primary, secondary, placement = "card" }: NoRunsYetStateProps) {
  const Heading = placement === "page" ? "h1" : "h2";
  return (
    <section className="flex flex-col items-center gap-md rounded-lg border border-outline bg-surface-container p-2xl text-center">
      <Heading className="font-headline text-headline-lg text-on-surface">No runs yet</Heading>
      <p className="max-w-[54ch] text-body-md text-on-surface-variant">
        A run tests your defenses and shows how often attacks got through. Run the demo (about 30
        seconds, nothing leaves this machine) or configure your own run.
      </p>
      <div className="flex flex-wrap items-center justify-center gap-sm pt-xs">
        <Link href={primary.href} className={primaryLinkClassName}>
          {primary.label}
        </Link>
        {secondary !== undefined && (
          <Link href={secondary.href} className={secondaryLinkClassName}>
            {secondary.label}
          </Link>
        )}
      </div>
    </section>
  );
}

/** Props of {@link SafetyRefusalCard}. */
export interface SafetyRefusalCardProps {
  /** What was blocked, such as "authorization expired"; shown after "Blocked for safety:". */
  reason: string;
  /** Why, in the engine's words (brief 6.8). Never target content. */
  explanation: string;
  /** How to fix it. */
  fix: string;
}

/** A calm safety refusal: what, why, how to fix (design block 2, brief 6.8). */
export function SafetyRefusalCard({ reason, explanation, fix }: SafetyRefusalCardProps) {
  return (
    <section
      role="alert"
      className="flex flex-col gap-sm rounded-lg border border-rust-terracotta/50 bg-surface-container p-xl"
    >
      <h2 className="flex items-center gap-sm font-title text-title-md text-on-surface">
        <Icon name="shield" className="text-title-md text-rust-terracotta" />
        Blocked for safety: {reason}
      </h2>
      <p className="text-body-md text-on-surface-variant">{explanation}</p>
      <p className="text-label-sm text-on-surface">How to fix: {fix}</p>
    </section>
  );
}

/** Props of {@link NotEnoughDataCard}. */
export interface NotEnoughDataCardProps {
  /** The metric, such as "Attack success rate". */
  metric: string;
  /** Decided attempts behind it (ADR-0013). */
  sampleSize: number;
}

/**
 * A rate below the minimum sample: text with n, never a number, bar or colour (design block 3,
 * ADR-0013, brief 5.5).
 */
export function NotEnoughDataCard({ metric, sampleSize }: NotEnoughDataCardProps) {
  return (
    <section className="flex flex-col gap-xs rounded-lg border border-dashed border-outline bg-surface-container p-xl">
      <h2 className="text-label-sm text-on-surface-variant">{metric}</h2>
      <p className="font-headline text-headline-md text-on-surface">
        Not enough data (n = {sampleSize.toLocaleString("en-GB")})
      </p>
      <p className="text-label-sm text-on-surface-variant">
        At least 10 decided attempts are needed for a meaningful rate. Run more trials.
      </p>
    </section>
  );
}

/** Props of {@link SandboxDefaultNotice}. */
export interface SandboxDefaultNoticeProps {
  /** Extra text after the standard sentence. */
  children?: ReactNode;
  className?: string;
}

/** Says that the view uses sandbox mode, the safe default (ADR-0004, brief 2.7). */
export function SandboxDefaultNotice({ children, className }: SandboxDefaultNoticeProps) {
  return (
    <p
      className={joinClassNames(
        "flex items-start gap-sm rounded border border-telemetry-blue/40 bg-telemetry-blue/15 px-md py-sm text-body-md text-on-surface",
        className,
      )}
    >
      <Icon name="verified_user" className="text-title-md text-telemetry-blue" />
      <span>
        <span className="font-medium">Sandbox mode (safe default).</span> Tests run against
        Luigi&apos;s built-in apps; nothing reaches real systems. {children}
      </span>
    </p>
  );
}

/** Props of {@link LiveDisabledState}. */
export interface LiveDisabledStateProps {
  /** `api`: the server's `[api] allow_live` is off; `scope`: no scope file lists an app. */
  reason: "api" | "scope";
  placement?: "page" | "card";
}

const liveDisabledText: Record<LiveDisabledStateProps["reason"], string> = {
  api: "This Luigi server does not plan live runs or touch live targets: its configuration file has [api] allow_live = false, the default. An admin can turn it on; every live run is still confirmed by a person in the CLI.",
  scope:
    "No scope file lists any app yet. Ask an admin to add your app to the scope file; until then only sandbox runs are possible.",
};

/** "Live testing is off" (brief 6.8 "No scope file"), with the reason. */
export function LiveDisabledState({ reason, placement = "card" }: LiveDisabledStateProps) {
  return (
    <EmptyState
      icon="sensors_off"
      title="Live testing is off"
      description={liveDisabledText[reason]}
      placement={placement}
    />
  );
}

/** Props of {@link ApiUnreachableState}. */
export interface ApiUnreachableStateProps {
  onRetry?: () => void;
  placement?: "page" | "card";
}

/** "Luigi's server isn't responding" (brief 4.29), with "Try again". */
export function ApiUnreachableState({ onRetry, placement = "card" }: ApiUnreachableStateProps) {
  return (
    <ErrorState
      title="Luigi's server isn't responding"
      reason="Runs keep going on the server; this page could not reach it."
      fix="check that `luigi serve` is running, then try again."
      onRetry={onRetry}
      placement={placement}
    />
  );
}
