import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { fixtureEvidence } from "../findings-fixtures";
import { EventLog } from "./EventLog";

const meta = {
  title: "Luigi/Findings/EventLog",
  component: EventLog,
  args: { events: fixtureEvidence.events, timeZone: "UTC" },
} satisfies Meta<typeof EventLog>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};
