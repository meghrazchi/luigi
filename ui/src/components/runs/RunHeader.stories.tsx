import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { fixtureProfile, runIds } from "@/test-support/runs-fixtures";

import { ButtonLink } from "../button-link/ButtonLink";
import { RunHeader } from "./RunHeader";

const meta = {
  title: "Luigi/Runs/RunHeader",
  component: RunHeader,
  args: {
    runId: runIds.completed,
    status: "completed",
    mode: "sandbox",
    profile: fixtureProfile,
    sandboxBackend: "loopback",
    job: "What happened in this run, how sure are we, and what should we fix first?",
    facts: ["16 Dec 2026, 06:18 CET", "2 m 13 s", "Trigger ui"],
    actions: (
      <ButtonLink href="/runs/compare/" variant="primary">
        Compare with previous run
      </ButtonLink>
    ),
  },
} satisfies Meta<typeof RunHeader>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Completed: Story = {};
export const RunningLive: Story = { args: { status: "running", mode: "live", actions: undefined } };
