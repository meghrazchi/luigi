import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { CopyButton } from "./CopyButton";

const meta = {
  title: "Luigi/Targets/CopyButton",
  component: CopyButton,
  args: { text: "9c41e2d07a5b", what: "plan hash" },
} satisfies Meta<typeof CopyButton>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};
