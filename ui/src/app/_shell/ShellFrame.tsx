"use client";

import { usePathname, useRouter } from "next/navigation";
import { useCallback, type ReactNode } from "react";

import { AppShell } from "@/components/app-shell/AppShell";
import { sectionForPath } from "@/components/app-shell/navigation";

import { ApiSessionGate } from "./ApiSessionGate";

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
  return (
    <AppShell
      currentSection={sectionForPath(pathname)}
      modeLabel={localModeLabel}
      user={{ ...localUser, timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone }}
      onNavigate={navigate}
    >
      <ApiSessionGate>{children}</ApiSessionGate>
    </AppShell>
  );
}
