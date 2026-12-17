import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { PairedDotChart } from "./PairedDotChart";

const meta = {
  title: "Luigi/Runs/PairedDotChart",
  component: PairedDotChart,
  args: {
    title: "Defense effect per technique",
    summary: "Defenses help most against direct-override.",
    firstName: "Defenses off",
    secondName: "Defenses on",
    rows: [
      {
        label: "direct-override",
        first: 0.88,
        second: 0.643,
        firstText: "88.0%",
        secondText: "64.3%",
      },
      {
        label: "indirect-document",
        first: 0.81,
        second: 0.542,
        firstText: "81.0%",
        secondText: "54.2%",
      },
      {
        label: "tool-arg-injection",
        first: undefined,
        second: 0.467,
        firstText: "Not enough data (n = 4)",
        secondText: "46.7%",
      },
    ],
  },
} satisfies Meta<typeof PairedDotChart>;

export default meta;
type Story = StoryObj<typeof meta>;

export const DefenseEffect: Story = {};
export const AsTable: Story = {};
