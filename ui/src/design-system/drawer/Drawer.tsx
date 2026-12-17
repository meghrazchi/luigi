"use client";

import * as DialogPrimitive from "@radix-ui/react-dialog";
import type { ReactNode } from "react";

import { joinClassNames } from "../class-names/class-names";

/** Props of {@link Drawer}. */
export interface DrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Accessible name of the drawer. Shown as a heading unless `header` replaces it. */
  title: string;
  /** Left for navigation, right for details and filters (design brief 6.1). */
  side?: "left" | "right";
  /** A custom header row (the mobile navigation shows the logo there). */
  header?: ReactNode;
  children: ReactNode;
}

/**
 * A side panel on Radix UI Dialog: modal, focus trapped, Escape closes and focus returns to the
 * trigger. Full height, up to 360 px wide.
 */
export function Drawer({
  open,
  onOpenChange,
  title,
  side = "right",
  header,
  children,
}: DrawerProps) {
  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="fixed inset-0 z-50 bg-deep-slate/80" />
        <DialogPrimitive.Content
          aria-describedby={undefined}
          className={joinClassNames(
            "fixed inset-y-0 z-50 flex w-[min(100vw,360px)] flex-col overflow-y-auto border-outline bg-surface text-on-surface",
            side === "left" ? "left-0 border-r" : "right-0 border-l",
          )}
        >
          {header === undefined ? (
            <DialogPrimitive.Title className="border-b border-outline px-lg py-md font-title text-title-md">
              {title}
            </DialogPrimitive.Title>
          ) : (
            <>
              <DialogPrimitive.Title className="sr-only">{title}</DialogPrimitive.Title>
              {header}
            </>
          )}
          {children}
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}

/** A button inside a {@link Drawer} that closes it, such as the header's close icon. */
export const DrawerClose = DialogPrimitive.Close;
