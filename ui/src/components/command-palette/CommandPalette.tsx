"use client";

import * as DialogPrimitive from "@radix-ui/react-dialog";
import { useId, useState, type KeyboardEvent } from "react";

import { joinClassNames } from "@/design-system/class-names/class-names";
import { Icon } from "@/design-system/icon/Icon";

/** One command or search result. Labels hold IDs and names only, never target content. */
export interface CommandItem {
  id: string;
  label: string;
  icon?: string;
  /** Right-hand text, such as a shortcut. */
  hint?: string;
  /** Extra words that match the search, such as an OWASP code. */
  keywords?: string[];
  onSelect: () => void;
}

/** A titled group of results, such as "Commands" or "Runs". */
export interface CommandGroup {
  label: string;
  items: CommandItem[];
}

/** Props of {@link CommandPalette}. */
export interface CommandPaletteProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  groups: CommandGroup[];
}

function matchesQuery(item: CommandItem, query: string): boolean {
  const needle = query.trim().toLowerCase();
  if (needle === "") {
    return true;
  }
  return [item.label, ...(item.keywords ?? [])].some((text) => text.toLowerCase().includes(needle));
}

/**
 * The Ctrl/Cmd+K command palette of `luigi_command_palette_active_runs` (design brief 3.2):
 * a search field over grouped results, arrow keys to move, Enter to run, Escape to close.
 * This is the skeleton: callers pass the groups (navigation now, API search later).
 */
export function CommandPalette({ open, onOpenChange, groups }: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const listId = useId();
  const optionIdPrefix = useId();

  const visibleGroups = groups
    .map((group) => ({ ...group, items: group.items.filter((item) => matchesQuery(item, query)) }))
    .filter((group) => group.items.length > 0);
  const visibleItems = visibleGroups.flatMap((group) => group.items);
  const boundedIndex = Math.min(activeIndex, Math.max(visibleItems.length - 1, 0));
  const activeItem = visibleItems[boundedIndex];

  // The palette has no trigger inside the dialog, so the only change Radix reports is closing.
  const closePalette = () => {
    setQuery("");
    setActiveIndex(0);
    onOpenChange(false);
  };

  const runItem = (item: CommandItem) => {
    closePalette();
    item.onSelect();
  };

  const onInputKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setActiveIndex((boundedIndex + 1) % Math.max(visibleItems.length, 1));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setActiveIndex((boundedIndex - 1 + visibleItems.length) % Math.max(visibleItems.length, 1));
    } else if (event.key === "Enter" && activeItem !== undefined) {
      event.preventDefault();
      runItem(activeItem);
    }
  };

  const optionId = (item: CommandItem) => `${optionIdPrefix}-${item.id}`;

  return (
    <DialogPrimitive.Root open={open} onOpenChange={closePalette}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="fixed inset-0 z-50 bg-deep-slate/80" />
        <DialogPrimitive.Content
          aria-describedby={undefined}
          className="fixed left-1/2 top-[10vh] z-50 w-[min(92vw,42rem)] -translate-x-1/2 overflow-hidden rounded-lg border border-outline bg-surface-container text-on-surface"
        >
          <DialogPrimitive.Title className="sr-only">Command palette</DialogPrimitive.Title>
          <div className="flex items-center gap-md border-b border-outline px-lg py-md">
            <Icon name="search" className="text-title-md text-on-surface-variant" />
            <input
              type="text"
              role="combobox"
              aria-expanded="true"
              aria-controls={listId}
              aria-autocomplete="list"
              aria-activedescendant={activeItem === undefined ? undefined : optionId(activeItem)}
              aria-label="Search runs, plans, OWASP categories, targets, or commands"
              placeholder="Search or type a command"
              value={query}
              onChange={(event) => {
                setQuery(event.target.value);
                setActiveIndex(0);
              }}
              onKeyDown={onInputKeyDown}
              className="w-full border-none bg-transparent p-0 text-body-md text-on-surface placeholder:text-on-surface-variant focus:outline-none"
            />
            <kbd className="rounded-sm border border-outline bg-surface-container-high px-sm py-0.5 font-mono text-mono-sm text-on-surface-variant">
              ESC
            </kbd>
          </div>
          <div
            id={listId}
            role="listbox"
            aria-label="Results"
            className="max-h-[60vh] divide-y divide-outline overflow-y-auto"
          >
            {visibleGroups.length === 0 ? (
              <p role="presentation" className="p-lg text-body-md text-on-surface-variant">
                No results for “{query}”.
              </p>
            ) : (
              visibleGroups.map((group) => (
                <div
                  key={group.label}
                  role="group"
                  aria-label={group.label}
                  className="flex flex-col gap-xs p-md"
                >
                  <span aria-hidden="true" className="px-sm text-label-sm text-on-surface-variant">
                    {group.label}
                  </span>
                  {group.items.map((item) => {
                    const isActive = item === activeItem;
                    return (
                      // Keyboard use goes through the combobox input (aria-activedescendant).
                      // eslint-disable-next-line jsx-a11y/click-events-have-key-events
                      <div
                        key={item.id}
                        id={optionId(item)}
                        role="option"
                        aria-selected={isActive}
                        tabIndex={-1}
                        onClick={() => {
                          runItem(item);
                        }}
                        className={joinClassNames(
                          "flex cursor-pointer items-center justify-between rounded px-sm py-sm",
                          isActive
                            ? "bg-surface-container-high"
                            : "hover:bg-surface-container-high",
                        )}
                      >
                        <span className="flex items-center gap-sm text-label-lg">
                          {item.icon !== undefined && (
                            <Icon
                              name={item.icon}
                              className={joinClassNames(
                                "text-title-md",
                                isActive ? "text-primary" : "text-on-surface-variant",
                              )}
                            />
                          )}
                          {item.label}
                        </span>
                        {item.hint !== undefined && (
                          <span className="font-mono text-mono-sm text-on-surface-variant">
                            {item.hint}
                          </span>
                        )}
                      </div>
                    );
                  })}
                </div>
              ))
            )}
          </div>
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}
