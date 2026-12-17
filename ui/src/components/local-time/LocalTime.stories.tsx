import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { LocalTime } from "./LocalTime";

const meta = {
  title: "Luigi/LocalTime",
  component: LocalTime,
  args: { utc: "2026-12-15T10:00:53Z", timeZone: "Europe/Berlin", locale: "en-GB" },
} satisfies Meta<typeof LocalTime>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Berlin: Story = {};
export const BrowserZone: Story = { args: { timeZone: undefined } };
export const NewYork: Story = { args: { timeZone: "America/New_York", locale: "en-US" } };
export const Invalid: Story = { args: { utc: "not a time" } };
