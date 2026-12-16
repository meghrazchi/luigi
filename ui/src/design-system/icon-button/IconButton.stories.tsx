import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { IconButton } from "./IconButton";

const meta = {
  title: "Design system/IconButton",
  component: IconButton,
  args: { icon: "search", label: "Search (Ctrl+K)" },
} satisfies Meta<typeof IconButton>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Round: Story = {};
export const Square: Story = {
  args: { icon: "close", label: "Close navigation menu", shape: "square" },
};
export const Disabled: Story = {
  args: { icon: "help", label: "Help and glossary", disabled: true },
};
