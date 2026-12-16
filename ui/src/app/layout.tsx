import type { Metadata, Viewport } from "next";
import type { ReactNode } from "react";

import "./fonts";
import "./globals.css";

import { Providers } from "./_shell/Providers";
import { ShellFrame } from "./_shell/ShellFrame";

export const metadata: Metadata = {
  title: "Luigi",
  description: "Verify your defenses with sandboxed scenarios.",
};

export const viewport: Viewport = {
  themeColor: "#0F1117",
  colorScheme: "dark",
};

/** The root of every page: dark theme as in the designs, providers and the app shell. */
export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="bg-surface font-body text-on-surface antialiased">
        <Providers>
          <ShellFrame>{children}</ShellFrame>
        </Providers>
      </body>
    </html>
  );
}
