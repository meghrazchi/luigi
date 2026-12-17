import Link from "next/link";
import type { ReactNode } from "react";

import { joinClassNames } from "@/design-system/class-names/class-names";
import { Icon } from "@/design-system/icon/Icon";

const variantClassNames = {
  primary: "bg-crisp-off-white text-deep-slate font-medium hover:bg-crisp-off-white/90",
  secondary:
    "border border-outline bg-surface-container text-on-surface hover:bg-surface-container-high",
  ghost: "text-telemetry-blue hover:underline",
} as const;

/** Props of {@link ButtonLink}. */
export interface ButtonLinkProps {
  href: string;
  variant?: keyof typeof variantClassNames;
  icon?: string;
  children: ReactNode;
}

/** A link that navigates, drawn like the designs' buttons (navigation is a link, not a button). */
export function ButtonLink({ href, variant = "secondary", icon, children }: ButtonLinkProps) {
  return (
    <Link
      href={href}
      className={joinClassNames(
        "inline-flex h-9 items-center justify-center gap-sm rounded-full px-lg text-label-lg",
        variantClassNames[variant],
      )}
    >
      {icon !== undefined && <Icon name={icon} className="text-title-md" />}
      {children}
    </Link>
  );
}
