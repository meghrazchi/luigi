"use client";

import { useId } from "react";

import type { AuditFilter } from "./audit-format";

/** Props of {@link AuditFilters}. */
export interface AuditFiltersProps {
  filter: AuditFilter;
  /** The actions to offer, such as `run.start`. */
  actions: string[];
  onChange: (filter: AuditFilter) => void;
}

const fieldClassName =
  "h-10 rounded border border-outline bg-surface px-md text-body-md text-on-surface";

/** The filters of the audit log (design brief 4.24): action, interface, result and a search. */
export function AuditFilters({ filter, actions, onChange }: AuditFiltersProps) {
  const fieldId = useId();
  const update = (change: Partial<AuditFilter>) => {
    onChange({ ...filter, ...change });
  };
  return (
    <div
      role="group"
      aria-label="Filters"
      className="grid grid-cols-1 gap-md sm:grid-cols-2 lg:grid-cols-4"
    >
      <div className="flex flex-col gap-xs">
        <label htmlFor={`${fieldId}-text`} className="text-label-sm text-on-surface-variant">
          Actor, object or audit ID
        </label>
        <input
          id={`${fieldId}-text`}
          type="search"
          value={filter.text}
          onChange={(event) => {
            update({ text: event.target.value });
          }}
          className={fieldClassName}
        />
      </div>
      <div className="flex flex-col gap-xs">
        <label htmlFor={`${fieldId}-action`} className="text-label-sm text-on-surface-variant">
          Action
        </label>
        <select
          id={`${fieldId}-action`}
          value={filter.action}
          onChange={(event) => {
            update({ action: event.target.value });
          }}
          className={fieldClassName}
        >
          <option value="">All actions</option>
          {actions.map((action) => (
            <option key={action} value={action}>
              {action}
            </option>
          ))}
        </select>
      </div>
      <div className="flex flex-col gap-xs">
        <label htmlFor={`${fieldId}-interface`} className="text-label-sm text-on-surface-variant">
          Interface
        </label>
        <select
          id={`${fieldId}-interface`}
          value={filter.actorInterface}
          onChange={(event) => {
            update({ actorInterface: event.target.value });
          }}
          className={fieldClassName}
        >
          <option value="">All interfaces</option>
          <option value="cli">CLI</option>
          <option value="mcp">MCP</option>
          <option value="ui">Web UI</option>
          <option value="system">Luigi itself</option>
        </select>
      </div>
      <div className="flex flex-col gap-xs">
        <label htmlFor={`${fieldId}-result`} className="text-label-sm text-on-surface-variant">
          Safety decision
        </label>
        <select
          id={`${fieldId}-result`}
          value={filter.result}
          onChange={(event) => {
            update({ result: event.target.value });
          }}
          className={fieldClassName}
        >
          <option value="">All decisions</option>
          <option value="allowed">Allowed</option>
          <option value="blocked">Blocked</option>
          <option value="not-evaluated">No check needed</option>
        </select>
      </div>
    </div>
  );
}
