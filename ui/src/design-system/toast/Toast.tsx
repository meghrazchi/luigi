"use client";

import * as ToastPrimitive from "@radix-ui/react-toast";
import { createContext, useCallback, useContext, useRef, useState, type ReactNode } from "react";

import { joinClassNames } from "../class-names/class-names";
import { Icon } from "../icon/Icon";

/** The kind of a toast; the icon and the text carry the meaning, not only the colour. */
export type ToastTone = "info" | "success" | "warning" | "error";

/** A message to show. Never put target content in a toast (design brief 2.6). */
export interface ToastMessage {
  title: string;
  description?: string;
  tone?: ToastTone;
  /** One action such as "Undo" or "View summary". */
  action?: { label: string; onAction: () => void };
}

interface QueuedToast extends ToastMessage {
  toastId: number;
}

type ShowToast = (message: ToastMessage) => void;

const ToastContext = createContext<ShowToast | null>(null);

const toneIcons: Record<ToastTone, string> = {
  info: "info",
  success: "check_circle",
  warning: "warning",
  error: "error",
};

const toneClassNames: Record<ToastTone, string> = {
  info: "text-telemetry-blue",
  success: "text-luigi-emerald",
  warning: "text-amber-caution",
  error: "text-crimson-alert",
};

/** The toast duration of design brief 3.2: 6 s, paused on hover and focus. */
export const toastDurationMs = 6000;

/**
 * Holds the toasts and renders them bottom-left, where they do not cover primary actions
 * (design brief 3.2). Toasts are announced politely by screen readers.
 */
export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<QueuedToast[]>([]);
  const nextToastId = useRef(1);

  const showToast = useCallback<ShowToast>((message) => {
    const toastId = nextToastId.current;
    nextToastId.current += 1;
    setToasts((current) => [...current, { ...message, toastId }]);
  }, []);

  const removeToast = useCallback((toastId: number) => {
    setToasts((current) => current.filter((toast) => toast.toastId !== toastId));
  }, []);

  return (
    <ToastContext.Provider value={showToast}>
      <ToastPrimitive.Provider duration={toastDurationMs} swipeDirection="left">
        {children}
        {toasts.map((toast) => {
          const tone = toast.tone ?? "info";
          return (
            <ToastPrimitive.Root
              key={toast.toastId}
              // Each toast starts open, so the only change Radix reports is closing.
              onOpenChange={() => {
                removeToast(toast.toastId);
              }}
              className="pointer-events-auto flex items-start gap-sm rounded-md border border-outline bg-surface-container-high p-md text-on-surface"
            >
              <Icon
                name={toneIcons[tone]}
                className={joinClassNames("text-title-md", toneClassNames[tone])}
              />
              <div className="flex flex-1 flex-col gap-xs">
                <ToastPrimitive.Title className="text-label-lg font-medium">
                  {toast.title}
                </ToastPrimitive.Title>
                {toast.description !== undefined && (
                  <ToastPrimitive.Description className="text-label-sm text-on-surface-variant">
                    {toast.description}
                  </ToastPrimitive.Description>
                )}
              </div>
              {toast.action !== undefined && (
                <ToastPrimitive.Action
                  altText={toast.action.label}
                  onClick={toast.action.onAction}
                  className="text-label-sm text-telemetry-blue hover:underline"
                >
                  {toast.action.label}
                </ToastPrimitive.Action>
              )}
              <ToastPrimitive.Close
                aria-label="Dismiss"
                className="text-on-surface-variant hover:text-on-surface"
              >
                <Icon name="close" className="text-title-md" />
              </ToastPrimitive.Close>
            </ToastPrimitive.Root>
          );
        })}
        <ToastPrimitive.Viewport className="pointer-events-none fixed bottom-0 left-0 z-50 flex w-[min(100vw,420px)] flex-col gap-sm p-lg" />
      </ToastPrimitive.Provider>
    </ToastContext.Provider>
  );
}

/** Returns the function that shows a toast. Needs a {@link ToastProvider} above. */
export function useToast(): ShowToast {
  const showToast = useContext(ToastContext);
  if (showToast === null) {
    throw new Error("useToast needs a ToastProvider above it.");
  }
  return showToast;
}
