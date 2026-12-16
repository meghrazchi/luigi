import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { fn } from "storybook/test";

import { Button } from "../button/Button";
import { Dialog } from "./Dialog";

// Copy from design brief 6.8 "Confirm abort".
const meta = {
  title: "Design system/Dialog",
  component: Dialog,
  args: {
    open: true,
    onOpenChange: fn(),
    title: "Abort this run?",
    description:
      "No new attempts start. Attempts in flight are cancelled and recorded as Interrupted. The run ends as aborted.",
    footer: (
      <>
        <Button variant="secondary">Keep running</Button>
        <Button variant="danger">Abort run</Button>
      </>
    ),
  },
} satisfies Meta<typeof Dialog>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Confirm: Story = {};
export const WithoutFooter: Story = {
  args: { footer: undefined, description: undefined, title: "Details" },
};
