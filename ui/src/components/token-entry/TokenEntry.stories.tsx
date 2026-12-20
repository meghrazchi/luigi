import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { fn } from "storybook/test";

import { TokenEntry } from "./TokenEntry";

const meta = {
  title: "Luigi/TokenEntry",
  component: TokenEntry,
  args: { onConnect: fn() },
} satisfies Meta<typeof TokenEntry>;

export default meta;
type Story = StoryObj<typeof meta>;

export const FirstVisit: Story = {};
export const Checking: Story = { args: { checking: true } };
export const WrongToken: Story = {
  args: {
    error:
      "Luigi did not accept this token. Copy it again from the token file; `luigi serve` writes a new one at every start.",
  },
};
export const Unreachable: Story = {
  args: { error: "Luigi did not answer. Check that `luigi serve` is still running." },
};
export const RejectedAfterRestart: Story = { args: { wasRejected: true } };
