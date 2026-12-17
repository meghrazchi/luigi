import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { fn } from "storybook/test";

import { TimeZoneField } from "./TimeZoneField";

const meta = {
  title: "Luigi/Settings/TimeZoneField",
  component: TimeZoneField,
  args: {
    value: null,
    browserZone: "Europe/Berlin",
    zones: ["America/New_York", "Asia/Tokyo", "Europe/Berlin", "UTC"],
    onChange: fn(),
  },
} satisfies Meta<typeof TimeZoneField>;

export default meta;
type Story = StoryObj<typeof meta>;

export const FollowsBrowser: Story = {};
export const Chosen: Story = { args: { value: "Asia/Tokyo" } };
