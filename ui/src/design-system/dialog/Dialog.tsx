"use client";

import * as DialogPrimitive from "@radix-ui/react-dialog";
import type { ReactNode } from "react";

import { Icon } from "../icon/Icon";

/** Props of {@link Dialog}. */
export interface DialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** The question or job, such as "Abort this run?". Never target content (design brief 2.6). */
  title: string;
  /** What will happen. */
  description?: ReactNode;
  children?: ReactNode;
  /** The buttons. Put the safe action first so it gets the default focus (design brief 6.1). */
  footer?: ReactNode;
}

/**
 * A modal dialog on Radix UI: focus trap, Escape closes, focus returns to the trigger. Use it
 * only for the confirmations listed in design brief 2.1; never to confirm safe actions.
 */
export function Dialog({ open, onOpenChange, title, description, children, footer }: DialogProps) {
  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="fixed inset-0 z-50 bg-deep-slate/80" />
        <DialogPrimitive.Content
          {...(description === undefined ? { "aria-describedby": undefined } : {})}
          className="fixed left-1/2 top-1/2 z-50 flex max-h-[85vh] w-[min(92vw,560px)] -translate-x-1/2 -translate-y-1/2 flex-col gap-md overflow-y-auto rounded-lg border border-outline bg-surface-container p-xl text-on-surface"
        >
          <div className="flex items-start justify-between gap-md">
            <DialogPrimitive.Title className="font-title text-title-md">
              {title}
            </DialogPrimitive.Title>
            <DialogPrimitive.Close
              aria-label="Close"
              className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded border border-outline text-on-surface-variant hover:text-on-surface"
            >
              <Icon name="close" className="text-title-md" />
            </DialogPrimitive.Close>
          </div>
          {description !== undefined && (
            <DialogPrimitive.Description className="text-body-md text-on-surface-variant">
              {description}
            </DialogPrimitive.Description>
          )}
          {children}
          {footer !== undefined && (
            <div className="flex flex-wrap justify-end gap-sm">{footer}</div>
          )}
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}
