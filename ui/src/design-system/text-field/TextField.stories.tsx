import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { TextField } from "./TextField";

const meta = {
  title: "Design system/TextField",
  component: TextField,
  args: { label: "Target name", placeholder: "support-bot-staging" },
} satisfies Meta<typeof TextField>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Empty: Story = {};
export const Filled: Story = { args: { defaultValue: "support-bot-staging" } };
export const WithHint: Story = { args: { hint: "Lowercase letters, digits and dashes." } };
export const WithError: Story = {
  args: {
    label: "Reply path",
    defaultValue: "reply.text",
    monospace: true,
    error: "This isn't a JSONPath expression. Start it with $, such as $.reply.text.",
  },
};
export const Disabled: Story = { args: { disabled: true, defaultValue: "support-bot-staging" } };
export const ReadOnly: Story = { args: { readOnly: true, defaultValue: "support-bot-staging" } };
