"use client";

import * as TooltipPrimitive from "@radix-ui/react-tooltip";
import type { ReactNode } from "react";

/** Props of {@link Tooltip}. */
export interface TooltipProps {
  /** Short text. Never put target content in a tooltip (design brief 2.6). */
  content: ReactNode;
  /** One focusable element, such as a button. */
  children: ReactNode;
  side?: "top" | "right" | "bottom" | "left";
}

/** Provides tooltip timing for the whole app; render once near the root. */
export function TooltipProvider({ children }: { children: ReactNode }) {
  return <TooltipPrimitive.Provider delayDuration={300}>{children}</TooltipPrimitive.Provider>;
}

/**
 * A tooltip on Radix UI: opens on hover and on keyboard focus, closes with Escape. Use it for
 * extra help, never for the only copy of essential information (design brief 6.1).
 */
export function Tooltip({ content, children, side = "top" }: TooltipProps) {
  return (
    <TooltipPrimitive.Root>
      <TooltipPrimitive.Trigger asChild>{children}</TooltipPrimitive.Trigger>
      <TooltipPrimitive.Portal>
        <TooltipPrimitive.Content
          side={side}
          sideOffset={6}
          className="z-50 max-w-xs rounded-sm border border-outline bg-surface-container-high px-sm py-xs text-label-sm text-on-surface"
        >
          {content}
        </TooltipPrimitive.Content>
      </TooltipPrimitive.Portal>
    </TooltipPrimitive.Root>
  );
}
