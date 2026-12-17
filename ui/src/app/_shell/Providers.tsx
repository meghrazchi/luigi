"use client";

import type { ReactNode } from "react";

import { QueryProvider } from "@/data/query-provider/QueryProvider";
import { ToastProvider } from "@/design-system/toast/Toast";
import { TooltipProvider } from "@/design-system/tooltip/Tooltip";

/** The app-wide providers: server data cache, tooltips and toasts. */
export function Providers({ children }: { children: ReactNode }) {
  return (
    <QueryProvider>
      <TooltipProvider>
        <ToastProvider>{children}</ToastProvider>
      </TooltipProvider>
    </QueryProvider>
  );
}
