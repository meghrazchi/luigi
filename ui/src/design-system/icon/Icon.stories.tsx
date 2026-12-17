import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { Icon } from "./Icon";

const meta = {
  title: "Design system/Icon",
  component: Icon,
  args: { name: "search", className: "text-headline-md text-on-surface" },
} satisfies Meta<typeof Icon>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

/** Every icon the designs use. */
export const DesignIcons: Story = {
  render: () => (
    <div className="flex flex-wrap gap-lg text-on-surface">
      {[
        "add",
        "analytics",
        "arrow_back",
        "bug_report",
        "check_circle",
        "close",
        "compare_arrows",
        "dashboard",
        "dns",
        "download",
        "help",
        "menu",
        "menu_book",
        "play_arrow",
        "play_circle",
        "search",
        "summarize",
        "verified_user",
      ].map((iconName) => (
        <span key={iconName} className="flex flex-col items-center gap-xs text-label-sm">
          <Icon name={iconName} className="text-headline-md" />
          {iconName}
        </span>
      ))}
    </div>
  ),
};
