"use client";

import type { ReactNode } from "react";

import { ApiSessionProvider } from "@/data/api-session/ApiSessionProvider";
import { QueryProvider } from "@/data/query-provider/QueryProvider";
import { ToastProvider } from "@/design-system/toast/Toast";
import { TooltipProvider } from "@/design-system/tooltip/Tooltip";

/** The app-wide providers: server data cache, the API session, tooltips and toasts. */
export function Providers({ children }: { children: ReactNode }) {
  return (
    <QueryProvider>
      <ApiSessionProvider>
        <TooltipProvider>
          <ToastProvider>{children}</ToastProvider>
        </TooltipProvider>
      </ApiSessionProvider>
    </QueryProvider>
  );
}
