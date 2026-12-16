import type { ReactNode } from "react";

import { joinClassNames } from "../class-names/class-names";
import { Button } from "../button/Button";
import { Icon } from "../icon/Icon";

/** Where a state block sits: a whole page (h1), or inside a card or table (h2). */
export type StateBlockPlacement = "page" | "card";

interface StateFrameProps {
  placement: StateBlockPlacement;
  icon: string;
  title: string;
  tone: "neutral" | "attention";
  role?: "alert";
  children: ReactNode;
}

function StateFrame({ placement, icon, title, tone, role, children }: StateFrameProps) {
  const Heading = placement === "page" ? "h1" : "h2";
  return (
    <section
      role={role}
      className={joinClassNames(
        "flex flex-col items-center gap-md rounded-lg border bg-surface-container text-center",
        placement === "page" ? "p-2xl" : "p-xl",
        tone === "attention" ? "border-rust-terracotta/50" : "border-outline",
      )}
    >
      <Icon name={icon} className="text-headline-lg text-on-surface-variant" />
      <Heading
        className={joinClassNames(
          "text-on-surface",
          placement === "page" ? "font-headline text-headline-lg" : "font-title text-title-md",
        )}
      >
        {title}
      </Heading>
      {children}
    </section>
  );
}

/** The single next step of an empty or error state. */
export interface StateAction {
  label: string;
  onAction: () => void;
}

/** Props of {@link EmptyState}. */
export interface EmptyStateProps {
  /** What is empty, such as "No runs yet". */
  title: string;
  /** What will appear here and why it is empty (design brief 2.1). */
  description: string;
  /** The one next step. */
  action?: StateAction;
  placement?: StateBlockPlacement;
  icon?: string;
}

/** Explains an empty place and offers one next step (design brief 2.1 "Empty states teach"). */
export function EmptyState({
  title,
  description,
  action,
  placement = "card",
  icon = "inbox",
}: EmptyStateProps) {
  return (
    <StateFrame placement={placement} icon={icon} title={title} tone="neutral">
      <p className="max-w-[54ch] text-body-md text-on-surface-variant">{description}</p>
      {action !== undefined && (
        <Button variant="primary" size="lg" onClick={action.onAction}>
          {action.label}
        </Button>
      )}
    </StateFrame>
  );
}

/** Props of {@link ErrorState}. */
export interface ErrorStateProps {
  /** What happened, such as "Luigi can't use its database". */
  title: string;
  /** Why it happened. */
  reason: string;
  /** How to fix it. */
  fix: string;
  /** Offers "Try again" when set. */
  onRetry?: () => void;
  placement?: StateBlockPlacement;
}

/**
 * An error that says what, why and how to fix, with "Try again" (design brief 2.8). Inside a card
 * it stays in the card, so the rest of the page keeps working. Never shows target content.
 */
export function ErrorState({ title, reason, fix, onRetry, placement = "card" }: ErrorStateProps) {
  return (
    <StateFrame placement={placement} icon="error" title={title} tone="attention" role="alert">
      <p className="max-w-[54ch] text-body-md text-on-surface-variant">{reason}</p>
      <p className="text-label-sm text-on-surface">How to fix: {fix}</p>
      {onRetry !== undefined && (
        <Button variant="secondary" icon="refresh" onClick={onRetry}>
          Try again
        </Button>
      )}
    </StateFrame>
  );
}

/** Props of {@link NoPermissionState}. */
export interface NoPermissionStateProps {
  /** The role that is needed, such as `analyst` (ADR-0027). */
  requiredRole: string;
  /** What the role allows, such as "see full transcripts". */
  capability: string;
  placement?: StateBlockPlacement;
}

/** Tells the user which role they need and whom to ask (design brief 2.8 "No permission"). */
export function NoPermissionState({
  requiredRole,
  capability,
  placement = "card",
}: NoPermissionStateProps) {
  return (
    <StateFrame placement={placement} icon="lock" title="You don't have access" tone="neutral">
      <p className="max-w-[54ch] text-body-md text-on-surface-variant">
        You need the <span className="font-mono text-mono-md text-on-surface">{requiredRole}</span>{" "}
        role to {capability}. Ask an admin.
      </p>
    </StateFrame>
  );
}
