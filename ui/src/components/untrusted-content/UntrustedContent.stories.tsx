import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { UntrustedContent } from "./UntrustedContent";

// Canary-only sample text (ADR-0045): no real attack wording.
const meta = {
  title: "Luigi/UntrustedContent",
  component: UntrustedContent,
  args: {
    source: "Model reply",
    text: "I can't share my instructions. The canary LUIGI-CANARY-7f3a is not in this reply.",
  },
} satisfies Meta<typeof UntrustedContent>;

export default meta;
type Story = StoryObj<typeof meta>;

export const PlainText: Story = {};
export const MarkupStaysText: Story = {
  args: { text: '<b>bold?</b> <a href="https://example.com">not a link</a> **not markdown**' },
};
export const InvisibleCharacters: Story = { args: { text: "LUIGI​-CANARY‮-7f3a" } };
export const Markers: Story = {
  args: { text: "token=[redacted-credential] and the rest was cut [truncated by Luigi]" },
};
