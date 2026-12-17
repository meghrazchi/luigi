import Link from "next/link";

import { joinClassNames } from "@/design-system/class-names/class-names";

/** Which half of "Catalog & Targets" is open. */
export type CatalogSection = "catalog" | "targets";

const sections: { id: CatalogSection; label: string; href: string }[] = [
  { id: "catalog", label: "Catalog", href: "/catalog/" },
  { id: "targets", label: "Targets", href: "/targets/" },
];

/**
 * The switch between the catalog and the targets: the designs show both on one "Catalog &
 * Targets" page (desktop) and switch between them with a segmented control (mobile).
 */
export function CatalogSectionSwitch({ current }: { current: CatalogSection }) {
  return (
    <nav
      aria-label="Catalog and targets"
      className="flex w-fit items-center gap-xs rounded-full border border-outline bg-surface-container p-xs"
    >
      {sections.map((section) => (
        <Link
          key={section.id}
          href={section.href}
          aria-current={section.id === current ? "page" : undefined}
          className={joinClassNames(
            "rounded-full px-lg py-xs text-label-lg",
            section.id === current
              ? "bg-crisp-off-white font-medium text-deep-slate"
              : "text-on-surface-variant hover:text-on-surface",
          )}
        >
          {section.label}
        </Link>
      ))}
    </nav>
  );
}
