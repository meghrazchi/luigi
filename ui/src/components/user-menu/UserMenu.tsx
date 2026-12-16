"use client";

import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import Link from "next/link";

import { Chip } from "@/design-system/chip/Chip";
import { Icon } from "@/design-system/icon/Icon";

/** Props of {@link UserMenu}. */
export interface UserMenuProps {
  /** Display name, such as "Local user". Never target content. */
  displayName: string;
  /** Role names as in ADR-0027, such as `analyst`; local mode shows "all roles". */
  roles: string[];
  /** IANA time zone used for times, such as `Europe/Berlin` (ADR-0043). */
  timeZone: string;
}

function initialOf(displayName: string): string {
  return displayName.trim().charAt(0).toUpperCase() || "?";
}

/**
 * The user pill of the top bar and its menu: name, roles, time zone and Settings (design brief
 * 3.2). Sign out arrives with the team server (Phase 8).
 */
export function UserMenu({ displayName, roles, timeZone }: UserMenuProps) {
  return (
    <DropdownMenu.Root>
      <DropdownMenu.Trigger
        aria-label={`User menu: ${displayName}`}
        className="inline-flex h-9 items-center gap-sm rounded-full border border-outline bg-surface-container pl-xs pr-md"
      >
        <span
          aria-hidden="true"
          className="inline-flex h-6 w-6 items-center justify-center rounded-full border border-outline bg-surface-container-high font-headline text-label-sm text-on-surface"
        >
          {initialOf(displayName)}
        </span>
        <span className="hidden text-label-sm text-on-surface sm:inline">{displayName}</span>
      </DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content
          align="end"
          sideOffset={6}
          className="z-50 flex min-w-64 flex-col gap-sm rounded-md border border-outline bg-surface-container p-md text-on-surface"
        >
          <DropdownMenu.Label className="flex flex-col gap-xs">
            <span className="text-label-lg font-medium">{displayName}</span>
            <span className="flex flex-wrap gap-xs">
              {roles.map((role) => (
                <Chip key={role} shape="tag">
                  {role}
                </Chip>
              ))}
            </span>
            <span className="text-label-sm text-on-surface-variant">Time zone: {timeZone}</span>
          </DropdownMenu.Label>
          <DropdownMenu.Separator className="h-px bg-outline" />
          <DropdownMenu.Item asChild>
            <Link
              href="/settings/"
              className="flex items-center gap-sm rounded px-sm py-xs text-label-lg outline-none data-[highlighted]:bg-surface-container-high"
            >
              <Icon name="settings" className="text-title-md text-on-surface-variant" />
              Settings
            </Link>
          </DropdownMenu.Item>
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  );
}
