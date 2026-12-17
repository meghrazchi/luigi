import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { fn } from "storybook/test";

import { Button } from "../button/Button";
import { ToastProvider, useToast, type ToastMessage } from "./Toast";

function ToastDemo({ message }: { message: ToastMessage }) {
  const showToast = useToast();
  return (
    <Button
      variant="secondary"
      onClick={() => {
        showToast(message);
      }}
    >
      Show toast
    </Button>
  );
}

const meta = {
  title: "Design system/Toast",
  component: ToastDemo,
  decorators: [
    (Story) => (
      <ToastProvider>
        <Story />
      </ToastProvider>
    ),
  ],
  args: { message: { title: "Run 01M9… started: 1,440 attempts.", tone: "info" } },
} satisfies Meta<typeof ToastDemo>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Info: Story = {};
export const SuccessWithUndo: Story = {
  args: {
    message: {
      title: "Marked as acknowledged.",
      tone: "success",
      action: { label: "Undo", onAction: fn() },
    },
  },
};
export const Warning: Story = {
  args: { message: { title: "Live updates paused. Reconnecting…", tone: "warning" } },
};
export const ErrorTone: Story = {
  args: {
    message: {
      title: "Budget reached",
      description: "Luigi stopped starting new attempts at 200,000 tokens.",
      tone: "error",
    },
  },
};
