"use client";

import Link from "next/link";

import { Chip } from "@/design-system/chip/Chip";
import { joinClassNames } from "@/design-system/class-names/class-names";
import { Drawer, DrawerClose } from "@/design-system/drawer/Drawer";
import { Icon } from "@/design-system/icon/Icon";

import { navigationSections, type SectionId } from "../app-shell/navigation";
import { BrandLink } from "../top-navigation/BrandLink";

/** Props of {@link MobileNavigationDrawer}. */
export interface MobileNavigationDrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  currentSection: SectionId | undefined;
  displayName: string;
  modeLabel: string;
  /** Count badges per section, such as open findings. Only real counts from the API. */
  badgeCounts?: Partial<Record<SectionId, number>>;
  /** The footer's primary action; omitted until the New run page exists. */
  newRun?: { label: string; href: string };
}

/**
 * The small-screen navigation of `luigi_mobile_navigation_drawer`: logo and close button, the seven
 * sections with icons, and a footer with the user and the mode chip. Choosing a link closes it.
 */
export function MobileNavigationDrawer({
  open,
  onOpenChange,
  currentSection,
  displayName,
  modeLabel,
  badgeCounts = {},
  newRun,
}: MobileNavigationDrawerProps) {
  const closeDrawer = () => {
    onOpenChange(false);
  };
  return (
    <Drawer
      open={open}
      onOpenChange={onOpenChange}
      side="left"
      title="Navigation menu"
      header={
        <div className="flex h-14 items-center justify-between border-b border-outline px-lg">
          <BrandLink />
          <DrawerClose
            aria-label="Close navigation menu"
            className="inline-flex h-9 w-9 items-center justify-center rounded border border-outline bg-surface-container text-on-surface"
          >
            <Icon name="close" className="text-title-md" />
          </DrawerClose>
        </div>
      }
    >
      <div className="flex flex-1 flex-col justify-between">
        <nav aria-label="Mobile navigation" className="flex flex-col gap-xs px-lg py-lg">
          {navigationSections.map((section) => {
            const isCurrent = section.id === currentSection;
            const badgeCount = badgeCounts[section.id];
            return (
              <Link
                key={section.id}
                href={section.href}
                onClick={closeDrawer}
                aria-current={isCurrent ? "page" : undefined}
                className={joinClassNames(
                  "flex min-h-11 items-center justify-between rounded px-md py-sm",
                  isCurrent
                    ? "bg-crisp-off-white font-medium text-deep-slate"
                    : "text-on-surface hover:bg-surface-container",
                )}
              >
                <span className="flex items-center gap-md">
                  <Icon
                    name={section.icon}
                    className={joinClassNames(
                      "text-title-md",
                      !isCurrent && "text-on-surface-variant",
                    )}
                  />
                  <span className="text-label-lg">{section.label}</span>
                </span>
                {badgeCount !== undefined && (
                  <Chip tone="attention" shape="tag">
                    {badgeCount}
                  </Chip>
                )}
              </Link>
            );
          })}
        </nav>
        <div className="flex flex-col gap-md border-t border-outline px-lg py-lg">
          {newRun !== undefined && (
            <Link
              href={newRun.href}
              onClick={closeDrawer}
              className="flex min-h-11 w-full items-center justify-center rounded bg-primary py-sm text-label-lg font-medium text-on-primary"
            >
              {newRun.label}
            </Link>
          )}
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-sm">
              <span
                aria-hidden="true"
                className="inline-flex h-7 w-7 items-center justify-center rounded-full border border-outline bg-surface-container-high font-headline text-label-sm text-on-surface"
              >
                {displayName.trim().charAt(0).toUpperCase()}
              </span>
              <span className="text-label-lg text-on-surface">{displayName}</span>
            </span>
            <Chip>{modeLabel}</Chip>
          </div>
        </div>
      </div>
    </Drawer>
  );
}
