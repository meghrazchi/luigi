"use client";

import { useId, useState } from "react";

import { glossaryTerms, type GlossaryTerm } from "./glossary-terms";
import { InlineCode } from "./InlineCode";

/** Props of {@link Glossary}. */
export interface GlossaryProps {
  /** The terms to show; defaults to the whole glossary. */
  terms?: readonly GlossaryTerm[];
}

function matches(term: GlossaryTerm, needle: string): boolean {
  return [term.term, term.meaning].some((text) => text.toLowerCase().includes(needle));
}

/**
 * The searchable glossary of design brief 4.28 and section 7. Each term has an anchor
 * (`#term-<id>`) so "?" tooltips can link to it.
 */
export function Glossary({ terms = glossaryTerms }: GlossaryProps) {
  const [query, setQuery] = useState("");
  const searchId = useId();
  const needle = query.trim().toLowerCase();
  const visibleTerms = needle === "" ? terms : terms.filter((term) => matches(term, needle));
  return (
    <div className="flex flex-col gap-md">
      <div className="flex flex-col gap-xs">
        <label htmlFor={searchId} className="text-label-sm text-on-surface-variant">
          Search the glossary
        </label>
        <input
          id={searchId}
          type="search"
          value={query}
          onChange={(event) => {
            setQuery(event.target.value);
          }}
          className="h-10 rounded border border-outline bg-surface px-md text-body-md text-on-surface"
        />
      </div>
      <p aria-live="polite" className="text-label-sm text-on-surface-variant">
        {visibleTerms.length === terms.length
          ? `${terms.length.toString()} terms`
          : `${visibleTerms.length.toString()} of ${terms.length.toString()} terms match “${query.trim()}”`}
      </p>
      {visibleTerms.length === 0 ? (
        <p className="text-body-md text-on-surface-variant">
          No term matches. Try a shorter word, such as “rate” or “canary”.
        </p>
      ) : (
        <dl className="divide-y divide-outline text-body-md">
          {visibleTerms.map((term) => (
            <div key={term.id} id={`term-${term.id}`} className="scroll-mt-20 py-sm">
              <dt className="font-medium text-on-surface">{term.term}</dt>
              <dd className="text-on-surface-variant">
                <InlineCode text={term.meaning} />
                <span className="block text-label-sm">Seen in: {term.seenIn}</span>
              </dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  );
}
