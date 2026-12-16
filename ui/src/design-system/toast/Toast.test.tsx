import { act, render, renderHook, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { ToastProvider, toastDurationMs, useToast, type ToastMessage } from "./Toast";

function ToastTrigger({ message }: { message: ToastMessage }) {
  const showToast = useToast();
  return (
    <button
      type="button"
      onClick={() => {
        showToast(message);
      }}
    >
      Show
    </button>
  );
}

describe("Toast", () => {
  it("toast_shown_has_title_description_and_undo_action", async () => {
    const onAction = vi.fn();
    render(
      <ToastProvider>
        <ToastTrigger
          message={{
            title: "Marked as acknowledged.",
            description: "Finding FND-0042",
            tone: "success",
            action: { label: "Undo", onAction },
          }}
        />
      </ToastProvider>,
    );
    await userEvent.click(screen.getByRole("button", { name: "Show" }));
    expect(await screen.findByText("Marked as acknowledged.")).toBeInTheDocument();
    expect(screen.getByText("Finding FND-0042")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Undo" }));
    expect(onAction).toHaveBeenCalledOnce();
  });

  it("toast_dismissed_is_removed", async () => {
    render(
      <ToastProvider>
        <ToastTrigger message={{ title: "Copied" }} />
      </ToastProvider>,
    );
    await userEvent.click(screen.getByRole("button", { name: "Show" }));
    await userEvent.click(screen.getByRole("button", { name: "Show" }));
    expect(await screen.findAllByText("Copied")).toHaveLength(2);
    const [firstDismiss] = screen.getAllByRole("button", { name: "Dismiss" });
    await userEvent.click(firstDismiss!);
    expect(screen.getAllByText("Copied")).toHaveLength(1);
  });

  it("toast_closes_itself_after_six_seconds", () => {
    vi.useFakeTimers();
    render(
      <ToastProvider>
        <ToastTrigger message={{ title: "Run started", tone: "info" }} />
      </ToastProvider>,
    );
    act(() => {
      screen.getByRole("button", { name: "Show" }).click();
    });
    expect(screen.getByText("Run started")).toBeInTheDocument();
    act(() => {
      vi.advanceTimersByTime(toastDurationMs + 500);
    });
    expect(screen.queryByText("Run started")).toBeNull();
    vi.useRealTimers();
  });

  it("use_toast_without_provider_throws", () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    expect(() => renderHook(() => useToast())).toThrow("useToast needs a ToastProvider above it.");
  });
});
