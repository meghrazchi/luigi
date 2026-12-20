import type { ReactNode } from "react";

import { Chip } from "@/design-system/chip/Chip";

/** A target's environment; production is flagged in red with an icon (design brief 4.17). */
export function EnvironmentChip({ environment }: { environment: string }) {
  if (environment === "production") {
    return (
      <Chip tone="danger" shape="tag" icon="factory">
        production
      </Chip>
    );
  }
  return (
    <Chip tone="neutral" shape="tag">
      {environment}
    </Chip>
  );
}

/** The scope window of a target: open now, or outside its window. */
export function ScopeWindowText({
  isAuthorizedNow,
  children,
}: {
  isAuthorizedNow: boolean;
  /** The window's end, usually a `LocalTime`. */
  children: ReactNode;
}) {
  return isAuthorizedNow ? (
    <span className="text-telemetry-blue">Valid until {children}</span>
  ) : (
    <span className="text-rust-terracotta">Outside its window (ends {children})</span>
  );
}
