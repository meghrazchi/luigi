import Link from "next/link";
import type { ReactNode } from "react";

import { joinClassNames } from "@/design-system/class-names/class-names";
import { Icon } from "@/design-system/icon/Icon";

/** Props of {@link ActionLink}. */
export interface ActionLinkProps {
  href: string;
  /** `primary` for the page's one primary action, `secondary` otherwise. */
  variant?: "primary" | "secondary";
  icon?: string;
  children: ReactNode;
}

/**
 * A navigation that looks like a button of the designs, such as "New run": it goes to another
 * page, so it is a link (design brief 2.6), styled as the primary or secondary button.
 */
export function ActionLink({ href, variant = "primary", icon, children }: ActionLinkProps) {
  return (
    <Link
      href={href}
      className={joinClassNames(
        "inline-flex h-10 items-center gap-xs rounded px-xl text-label-lg font-medium focus-visible:outline focus-visible:outline-2 focus-visible:outline-telemetry-blue",
        variant === "primary"
          ? "bg-crisp-off-white text-deep-slate hover:bg-crisp-off-white/90"
          : "border border-outline bg-surface-container text-on-surface hover:bg-surface-container-high",
      )}
    >
      {icon !== undefined && <Icon name={icon} className="text-title-md" />}
      {children}
    </Link>
  );
}
