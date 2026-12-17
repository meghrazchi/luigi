import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { FixtureList, fixtureApps } from "./FixtureList";

const meta = {
  title: "Luigi/Targets/FixtureList",
  component: FixtureList,
} satisfies Meta<typeof FixtureList>;

export default meta;
type Story = StoryObj<typeof meta>;

export const AllFixtures: Story = {};
export const Few: Story = { args: { fixtures: fixtureApps.slice(0, 3) } };
