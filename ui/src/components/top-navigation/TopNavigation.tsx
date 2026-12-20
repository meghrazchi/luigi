"use client";

import Link from "next/link";

import { Chip } from "@/design-system/chip/Chip";
import { joinClassNames } from "@/design-system/class-names/class-names";
import { Icon } from "@/design-system/icon/Icon";
import { IconButton } from "@/design-system/icon-button/IconButton";
import { Tooltip } from "@/design-system/tooltip/Tooltip";

import { navigationSections, type SectionId } from "../app-shell/navigation";
import { UserMenu, type UserMenuProps } from "../user-menu/UserMenu";
import { BrandLink } from "./BrandLink";

/** Props of {@link TopNavigation}. */
export interface TopNavigationProps {
  /** The highlighted section; `undefined` on pages outside the sections. */
  currentSection: SectionId | undefined;
  /** The mode chip text, such as `Sandbox · Local`. */
  modeLabel: string;
  /** Shows the red `LIVE` chip instead of the mode chip (design `luigi_live_run_confirm`). */
  live?: boolean;
  user: UserMenuProps;
  onOpenSearch: () => void;
  onOpenNavigation: () => void;
}

/**
 * The 56 px top bar of the designs: logo, the pill navigation (from 1200 px), the mode chip,
 * search (Ctrl/Cmd+K), help and the user menu. Below 1200 px a menu button opens the drawer.
 */
export function TopNavigation({
  currentSection,
  modeLabel,
  live = false,
  user,
  onOpenSearch,
  onOpenNavigation,
}: TopNavigationProps) {
  return (
    <header className="h-14 border-b border-outline bg-surface/95 px-lg sm:px-xl">
      <div className="mx-auto flex h-full max-w-[1440px] items-center justify-between gap-lg">
        <div className="flex items-center gap-sm">
          <IconButton
            icon="menu"
            label="Open navigation menu"
            className="lg:hidden"
            onClick={onOpenNavigation}
          />
          <BrandLink />
        </div>
        <nav
          aria-label="Primary navigation"
          className="hidden items-center gap-xs rounded-full border border-outline bg-surface-container p-xs lg:flex"
        >
          {navigationSections.map((section) => {
            const isCurrent = section.id === currentSection;
            return (
              <Link
                key={section.id}
                href={section.href}
                aria-current={isCurrent ? "page" : undefined}
                className={joinClassNames(
                  "rounded-full px-lg py-xs text-label-lg transition-colors duration-state-change",
                  isCurrent
                    ? "bg-crisp-off-white font-medium text-deep-slate"
                    : "text-on-surface-variant hover:text-on-surface",
                )}
              >
                {section.label}
              </Link>
            );
          })}
        </nav>
        <div className="flex shrink-0 items-center gap-sm">
          <span className="hidden md:inline-flex">
            {live ? (
              <Chip tone="danger" icon="sensors">
                LIVE
              </Chip>
            ) : (
              <Chip>{modeLabel}</Chip>
            )}
          </span>
          <IconButton
            icon="search"
            label="Search (Ctrl+K)"
            aria-keyshortcuts="Control+K Meta+K"
            onClick={onOpenSearch}
          />
          <Tooltip content="Help and glossary">
            <Link
              href="/help/"
              aria-label="Help and glossary"
              className="inline-flex h-9 w-9 items-center justify-center rounded-full border border-outline bg-surface-container text-on-surface-variant hover:text-on-surface"
            >
              <Icon name="help" className="text-title-md" />
            </Link>
          </Tooltip>
          <UserMenu {...user} />
        </div>
      </div>
    </header>
  );
}
