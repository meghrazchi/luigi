"use client";

import * as TabsPrimitive from "@radix-ui/react-tabs";
import type { ReactNode } from "react";

/** One tab of {@link Tabs}. */
export interface TabItem {
  value: string;
  label: ReactNode;
  content: ReactNode;
}

/** Props of {@link Tabs}. */
export interface TabsProps {
  /** Accessible name of the tab list, such as "Run sections". */
  label: string;
  items: TabItem[];
  defaultValue?: string;
  value?: string;
  onValueChange?: (value: string) => void;
}

/**
 * Tabs on Radix UI with the designs' underline style. Arrow keys move between tabs. For page
 * sections that change the URL, use links with `aria-current` instead.
 */
export function Tabs({ label, items, defaultValue, value, onValueChange }: TabsProps) {
  return (
    <TabsPrimitive.Root
      defaultValue={defaultValue ?? items[0]?.value}
      value={value}
      onValueChange={onValueChange}
      className="flex flex-col gap-lg"
    >
      <TabsPrimitive.List
        aria-label={label}
        className="flex items-center gap-lg border-b border-outline"
      >
        {items.map((item) => (
          <TabsPrimitive.Trigger
            key={item.value}
            value={item.value}
            className="border-b-2 border-transparent pb-sm text-label-lg text-on-surface-variant transition-colors duration-state-change hover:text-on-surface data-[state=active]:border-crisp-off-white data-[state=active]:font-medium data-[state=active]:text-on-surface"
          >
            {item.label}
          </TabsPrimitive.Trigger>
        ))}
      </TabsPrimitive.List>
      {items.map((item) => (
        <TabsPrimitive.Content key={item.value} value={item.value}>
          {item.content}
        </TabsPrimitive.Content>
      ))}
    </TabsPrimitive.Root>
  );
}
