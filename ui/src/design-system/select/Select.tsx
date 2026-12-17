"use client";

import * as SelectPrimitive from "@radix-ui/react-select";
import { useId } from "react";

import { Icon } from "../icon/Icon";

/** One option of {@link Select}. */
export interface SelectOption {
  value: string;
  label: string;
  disabled?: boolean;
}

/** Props of {@link Select}. */
export interface SelectProps {
  label: string;
  options: SelectOption[];
  value?: string;
  defaultValue?: string;
  onValueChange?: (value: string) => void;
  placeholder?: string;
  disabled?: boolean;
}

/** A labelled single select on Radix UI: keyboard and type-ahead support, no native styling gaps. */
export function Select({
  label,
  options,
  value,
  defaultValue,
  onValueChange,
  placeholder = "Choose…",
  disabled = false,
}: SelectProps) {
  const labelId = useId();
  return (
    <div className="flex flex-col gap-xs">
      <span id={labelId} className="text-label-lg text-on-surface">
        {label}
      </span>
      <SelectPrimitive.Root
        value={value}
        defaultValue={defaultValue}
        onValueChange={onValueChange}
        disabled={disabled}
      >
        <SelectPrimitive.Trigger
          aria-labelledby={labelId}
          className="inline-flex h-9 items-center justify-between gap-sm rounded border border-outline bg-surface px-md text-body-md text-on-surface disabled:opacity-50 data-[placeholder]:text-on-surface-variant"
        >
          <SelectPrimitive.Value placeholder={placeholder} />
          <SelectPrimitive.Icon>
            <Icon name="expand_more" className="text-title-md" />
          </SelectPrimitive.Icon>
        </SelectPrimitive.Trigger>
        <SelectPrimitive.Portal>
          <SelectPrimitive.Content
            position="popper"
            sideOffset={4}
            className="z-50 min-w-[var(--radix-select-trigger-width)] rounded border border-outline bg-surface-container p-xs text-on-surface"
          >
            <SelectPrimitive.Viewport>
              {options.map((option) => (
                <SelectPrimitive.Item
                  key={option.value}
                  value={option.value}
                  disabled={option.disabled}
                  className="flex cursor-default items-center justify-between gap-sm rounded-sm px-sm py-xs text-body-md outline-none data-[disabled]:opacity-50 data-[highlighted]:bg-surface-container-high"
                >
                  <SelectPrimitive.ItemText>{option.label}</SelectPrimitive.ItemText>
                  <SelectPrimitive.ItemIndicator>
                    <Icon name="check" className="text-title-md" />
                  </SelectPrimitive.ItemIndicator>
                </SelectPrimitive.Item>
              ))}
            </SelectPrimitive.Viewport>
          </SelectPrimitive.Content>
        </SelectPrimitive.Portal>
      </SelectPrimitive.Root>
    </div>
  );
}
