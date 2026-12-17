import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { fn } from "storybook/test";

import { SetupStepList } from "./SetupStepList";

// Steps of docs/design/luigi_setup_wizard.
const meta = {
  title: "Luigi/Setup/SetupStepList",
  component: SetupStepList,
  args: {
    onSelect: fn(),
    steps: [
      { id: "terms", label: "1. Welcome and terms", status: "done" },
      { id: "server", label: "2. Server and database", status: "done" },
      { id: "machine", label: "3. This machine", status: "current" },
      { id: "zone", label: "4. Time zone", status: "todo" },
      { id: "live", label: "5. Live testing (optional)", status: "todo" },
      { id: "first", label: "6. First result", status: "todo" },
    ],
  },
} satisfies Meta<typeof SetupStepList>;

export default meta;
type Story = StoryObj<typeof meta>;

export const InProgress: Story = {};
