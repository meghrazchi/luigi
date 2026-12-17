import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { CatalogSectionSwitch } from "./CatalogSectionSwitch";

const meta = {
  title: "Luigi/Catalog/CatalogSectionSwitch",
  component: CatalogSectionSwitch,
  args: { current: "catalog" },
} satisfies Meta<typeof CatalogSectionSwitch>;

export default meta;
type Story = StoryObj<typeof meta>;

export const CatalogOpen: Story = {};
export const TargetsOpen: Story = { args: { current: "targets" } };
