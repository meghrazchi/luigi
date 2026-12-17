import Link from "next/link";
import type { ReactNode } from "react";

import { joinClassNames } from "@/design-system/class-names/class-names";
import { Icon } from "@/design-system/icon/Icon";

const variantClassNames = {
  primary: "bg-crisp-off-white text-deep-slate font-medium hover:bg-crisp-off-white/90",
  secondary:
    "bg-surface-container border border-outline text-on-surface hover:bg-surface-container-high",
  ghost: "text-telemetry-blue hover:underline",
} as const;

/** Props of {@link ButtonLink}. */
export interface ButtonLinkProps {
  href: string;
  variant?: keyof typeof variantClassNames;
  icon?: string;
  children: ReactNode;
}

/**
 * A link that looks like the designs' pill button, for actions that open another page (such as
 * "Add app", "New run" or "Run this plan"): navigation stays a link for keyboard and screen reader users.
 */
export function ButtonLink({ href, variant = "secondary", icon, children }: ButtonLinkProps) {
  return (
    <Link
      href={href}
      className={joinClassNames(
        "inline-flex h-9 items-center justify-center gap-sm rounded-full px-lg text-label-lg transition-colors duration-state-change ease-state-change",
        variantClassNames[variant],
      )}
    >
      {icon !== undefined && <Icon name={icon} className="text-title-md" />}
      {children}
    </Link>
  );
}
