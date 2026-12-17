import type { Preview } from "@storybook/nextjs-vite";

import "../src/app/fonts";
import "../src/app/globals.css";

import { ToastProvider } from "../src/design-system/toast/Toast";
import { TooltipProvider } from "../src/design-system/tooltip/Tooltip";

const preview: Preview = {
  parameters: {
    nextjs: { appDirectory: true },
    backgrounds: { disable: true },
    a11y: { test: "error" },
  },
  decorators: [
    (Story) => {
      document.documentElement.classList.add("dark");
      return (
        <TooltipProvider>
          <ToastProvider>
            <div className="min-h-screen bg-surface p-xl font-body text-on-surface antialiased">
              <Story />
            </div>
          </ToastProvider>
        </TooltipProvider>
      );
    },
  ],
};

export default preview;
