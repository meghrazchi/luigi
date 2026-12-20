"use client";

import { usePathname, useRouter } from "next/navigation";
import { useCallback, useState, type ReactNode } from "react";

import { AppShell } from "@/components/app-shell/AppShell";
import { sectionForPath } from "@/components/app-shell/navigation";
import {
  browserTimeZone,
  useTimeZonePreference,
} from "@/components/local-time/time-zone-preference";

import { ApiSessionGate } from "./ApiSessionGate";
import { useActiveRunsGroup } from "./use-active-runs-group";
import { useWarmWebFonts } from "./warm-web-fonts";

/** Local mode, the only mode until the team server (design brief 3.5). */
const localModeLabel = "Sandbox · Local";
const localUser = { displayName: "Local user", roles: ["all roles"] };

/** Connects the presentational app shell to the router. */
export function ShellFrame({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const navigate = useCallback(
    (href: string) => {
      router.push(href);
    },
    [router],
  );
  const [paletteOpen, setPaletteOpen] = useState(false);
  const activeRunsGroups = useActiveRunsGroup(paletteOpen, navigate);
  const timeZone = useTimeZonePreference() ?? browserTimeZone();
  useWarmWebFonts();
  return (
    <AppShell
      currentSection={sectionForPath(pathname)}
      modeLabel={localModeLabel}
      user={{ ...localUser, timeZone }}
      onNavigate={navigate}
      extraCommandGroups={activeRunsGroups}
      onCommandPaletteOpenChange={setPaletteOpen}
    >
      <ApiSessionGate>{children}</ApiSessionGate>
    </AppShell>
  );
}
