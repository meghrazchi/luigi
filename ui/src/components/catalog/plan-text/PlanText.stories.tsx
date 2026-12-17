import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { directInjectionText } from "@/test-support/catalog-targets/fixtures";

import { PlanText } from "./PlanText";

const meta = {
  title: "Luigi/Catalog/PlanText",
  component: PlanText,
  args: { view: directInjectionText },
} satisfies Meta<typeof PlanText>;

export default meta;
type Story = StoryObj<typeof meta>;

export const EveryBlock: Story = {};
