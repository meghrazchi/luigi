import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { AbortRunDialog } from "./AbortRunDialog";

const meta = {
  title: "Luigi/Runs/AbortRunDialog",
  component: AbortRunDialog,
  args: {
    open: true,
    onOpenChange: () => undefined,
    onConfirm: () => undefined,
  },
} satisfies Meta<typeof AbortRunDialog>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Confirm: Story = {};
export const Sending: Story = { args: { pending: true } };
export const Failed: Story = { args: { errorMessage: "This run is not running any more." } };
