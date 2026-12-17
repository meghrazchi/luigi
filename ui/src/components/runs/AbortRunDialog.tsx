"use client";

import { Button } from "@/design-system/button/Button";
import { Dialog } from "@/design-system/dialog/Dialog";

/** Props of {@link AbortRunDialog}. */
export interface AbortRunDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Called when the person confirms. */
  onConfirm: () => void;
  /** While the abort request is being sent. */
  pending?: boolean;
  /** Why the last request failed, from the API's problem. Never target content. */
  errorMessage?: string;
}

/**
 * The confirmation of design brief 4.9: abort is not undoable, so it asks first. "Keep running"
 * comes first and gets the default focus; "Abort run" is the danger action.
 */
export function AbortRunDialog({
  open,
  onOpenChange,
  onConfirm,
  pending = false,
  errorMessage,
}: AbortRunDialogProps) {
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Abort this run?"
      description="No new attempts start. Attempts in flight are cancelled and recorded as Interrupted. The run ends as aborted. You can't resume an aborted run."
      footer={
        <>
          <Button
            variant="secondary"
            onClick={() => {
              onOpenChange(false);
            }}
          >
            Keep running
          </Button>
          <Button variant="danger" loading={pending} onClick={onConfirm}>
            Abort run
          </Button>
        </>
      }
    >
      {errorMessage !== undefined && (
        <p role="alert" className="text-body-md text-crimson-alert">
          {errorMessage}
        </p>
      )}
    </Dialog>
  );
}
