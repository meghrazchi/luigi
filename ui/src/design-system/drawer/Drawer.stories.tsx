import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { fn } from "storybook/test";

import { Drawer } from "./Drawer";

const meta = {
  title: "Design system/Drawer",
  component: Drawer,
  args: {
    open: true,
    onOpenChange: fn(),
    title: "Audit details",
    children: <p className="p-lg text-body-md text-on-surface-variant">Drawer content</p>,
  },
} satisfies Meta<typeof Drawer>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Right: Story = {};
export const Left: Story = { args: { side: "left", title: "Navigation" } };
