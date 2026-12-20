"use client";

import { lazy, Suspense, useCallback, useMemo, useState, type ReactNode } from "react";

import type { CommandGroup } from "../command-palette/CommandPalette";
import {
  paletteCommands,
  palettePages,
  type PaletteDestination,
} from "../command-palette/palette-destinations";
import { useCommandPaletteShortcut } from "../command-palette/use-command-palette-shortcut";
import { LiveBar, type LiveBarProps } from "../live-bar/LiveBar";
import { TopNavigation } from "../top-navigation/TopNavigation";
import type { UserMenuProps } from "../user-menu/UserMenu";
import { navigationSections, type SectionId } from "./navigation";

// The palette and the drawer load on their first opening: they are dialogs, and keeping them out
// of the shared first load leaves room for the pages (ADR-0064 budget).
const CommandPalette = lazy(() =>
  import("../command-palette/CommandPalette").then((module) => ({
    default: module.CommandPalette,
  })),
);
const MobileNavigationDrawer = lazy(() =>
  import("../mobile-navigation-drawer/MobileNavigationDrawer").then((module) => ({
    default: module.MobileNavigationDrawer,
  })),
);

/** Props of {@link AppShell}. */
export interface AppShellProps {
  currentSection: SectionId | undefined;
  /** The mode chip text, such as `Sandbox · Local`. */
  modeLabel: string;
  user: UserMenuProps;
  /** Shows the persistent `LIVE` bar (design brief 2.7). */
  live?: LiveBarProps;
  /** Moves to a URL; the app passes the router so the shell stays presentational. */
  onNavigate: (href: string) => void;
  /** Extra palette groups, such as active runs from the API. */
  extraCommandGroups?: CommandGroup[];
  /** Told when the command palette opens or closes, so the app loads its data only when open. */
  onCommandPaletteOpenChange?: (open: boolean) => void;
  children: ReactNode;
}

/**
 * The frame of every page: skip link, sticky top bar, the `LIVE` bar when a live flow is open,
 * the mobile navigation drawer, the command palette (Ctrl/Cmd+K) and the main landmark.
 */
export function AppShell({
  currentSection,
  modeLabel,
  user,
  live,
  onNavigate,
  extraCommandGroups = [],
  onCommandPaletteOpenChange,
  children,
}: AppShellProps) {
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [drawerLoaded, setDrawerLoaded] = useState(false);
  const [paletteOpen, setPaletteOpenState] = useState(false);
  const [paletteLoaded, setPaletteLoaded] = useState(false);
  const setPaletteOpen = useCallback(
    (open: boolean) => {
      setPaletteLoaded(true);
      setPaletteOpenState(open);
      onCommandPaletteOpenChange?.(open);
    },
    [onCommandPaletteOpenChange],
  );
  const openPalette = useCallback(() => {
    setPaletteOpen(true);
  }, [setPaletteOpen]);
  useCommandPaletteShortcut(openPalette);

  const commandGroups = useMemo<CommandGroup[]>(() => {
    const toItem = (destination: PaletteDestination, labelPrefix = "") => ({
      id: destination.id,
      label: `${labelPrefix}${destination.label}`,
      icon: destination.icon,
      keywords: destination.keywords,
      onSelect: () => {
        onNavigate(destination.href);
      },
    });
    return [
      ...extraCommandGroups,
      { label: "Commands", items: paletteCommands.map((command) => toItem(command)) },
      {
        label: "Go to",
        items: [
          ...navigationSections.map((section) =>
            toItem({ ...section, id: `go-${section.id}` }, "Go to "),
          ),
          ...palettePages.map((page) => toItem({ ...page, id: `go-${page.id}` }, "Go to ")),
        ],
      },
    ];
  }, [extraCommandGroups, onNavigate]);

  return (
    <div className="flex min-h-screen flex-col bg-surface font-body text-on-surface antialiased">
      <a
        href="#main-content"
        className="sr-only z-50 rounded bg-crisp-off-white px-lg py-sm text-label-lg text-deep-slate focus:not-sr-only focus:fixed focus:left-sm focus:top-sm"
      >
        Skip to content
      </a>
      <div className="sticky top-0 z-40">
        <TopNavigation
          currentSection={currentSection}
          modeLabel={modeLabel}
          live={live !== undefined}
          user={user}
          onOpenSearch={openPalette}
          onOpenNavigation={() => {
            setDrawerLoaded(true);
            setDrawerOpen(true);
          }}
        />
        {live !== undefined && <LiveBar {...live} />}
      </div>
      <Suspense fallback={null}>
        {drawerLoaded && (
          <MobileNavigationDrawer
            open={drawerOpen}
            onOpenChange={setDrawerOpen}
            currentSection={currentSection}
            displayName={user.displayName}
            modeLabel={modeLabel}
            newRun={{ label: "New sandbox run", href: "/runs/new/" }}
          />
        )}
        {paletteLoaded && (
          <CommandPalette open={paletteOpen} onOpenChange={setPaletteOpen} groups={commandGroups} />
        )}
      </Suspense>
      <main
        id="main-content"
        tabIndex={-1}
        className="mx-auto flex w-full max-w-[1440px] flex-1 flex-col gap-lg px-lg py-xl focus:outline-none sm:px-xl"
      >
        {children}
      </main>
    </div>
  );
}
