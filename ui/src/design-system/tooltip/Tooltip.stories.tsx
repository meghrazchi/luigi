import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { Tooltip } from "./Tooltip";

const meta = {
  title: "Design system/Tooltip",
  component: Tooltip,
  args: {
    content: "ASR: share of decided attack attempts that got past the defenses. Lower is better.",
    children: (
      <button type="button" className="text-on-surface underline">
        Attack success rate
      </button>
    ),
  },
} satisfies Meta<typeof Tooltip>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};
export const OnTheRight: Story = { args: { side: "right" } };
