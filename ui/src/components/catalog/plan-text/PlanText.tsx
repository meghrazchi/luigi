import Link from "next/link";
import type { ReactNode } from "react";

import type { ApiSchema } from "@/data/api-client/api-client";

import { planHref } from "../catalog-routes";

/** A plan's text as the API serves it: typed blocks of plain text, never HTML (ADR-0066 d). */
export type PlanTextView = ApiSchema<"PlanTextView">;
type TextBlock = ApiSchema<"TextBlock">;
type TextSpan = ApiSchema<"TextSpan">;
type TextLink = ApiSchema<"TextLink">;

const linkClassName = "text-telemetry-blue underline underline-offset-2";

/** The category of a full plan ID such as `21-ai-ml-llm/14-system-prompt-leakage`. */
function categoryOf(planId: string): string {
  return planId.replace(/\/.*$/, "");
}

/** Only `http` and `https` addresses become links; the API sends no other kind. */
function isWebAddress(url: string): boolean {
  return url.startsWith("https://") || url.startsWith("http://");
}

function LinkedText({ link, children }: { link: TextLink; children: ReactNode }) {
  if (link.kind === "plan") {
    return (
      <Link href={planHref(categoryOf(link.plan_id), link.plan_id)} className={linkClassName}>
        {children}
      </Link>
    );
  }
  if (!isWebAddress(link.url)) {
    return <>{children}</>;
  }
  return (
    <a href={link.url} className={linkClassName} target="_blank" rel="noopener noreferrer">
      {children}
    </a>
  );
}

function Span({ span }: { span: TextSpan }) {
  let content: ReactNode = span.text;
  if (span.code) {
    content = (
      <code className="rounded-sm bg-surface-container-high px-xs font-mono text-mono-md">
        {content}
      </code>
    );
  }
  if (span.emphasis) {
    content = <em>{content}</em>;
  }
  if (span.strong) {
    content = <strong className="font-semibold text-on-surface">{content}</strong>;
  }
  return span.link === null ? content : <LinkedText link={span.link}>{content}</LinkedText>;
}

function Spans({ spans }: { spans: TextSpan[] }) {
  return (
    <>
      {spans.map((span, index) => (
        <Span key={index} span={span} />
      ))}
    </>
  );
}

function Heading({ level, spans }: { level: number; spans: TextSpan[] }) {
  const className = "text-label-lg font-semibold text-on-surface";
  const content = <Spans spans={spans} />;
  if (level <= 3) {
    return <h3 className={className}>{content}</h3>;
  }
  if (level === 4) {
    return <h4 className={className}>{content}</h4>;
  }
  return <h5 className={className}>{content}</h5>;
}

function Block({ block }: { block: TextBlock }) {
  switch (block.kind) {
    case "heading":
      return <Heading level={block.level} spans={block.spans} />;
    case "paragraph":
      return (
        <p className="whitespace-pre-line">
          <Spans spans={block.spans} />
        </p>
      );
    case "list": {
      const items = block.items.map((item, index) => (
        <li key={index} className="flex flex-col gap-xs">
          <Blocks blocks={item.blocks} />
        </li>
      ));
      return block.start === null ? (
        <ul className="ml-lg flex list-disc flex-col gap-xs">{items}</ul>
      ) : (
        <ol start={block.start} className="ml-lg flex list-decimal flex-col gap-xs">
          {items}
        </ol>
      );
    }
    case "table":
      return (
        <div
          className="overflow-x-auto"
          tabIndex={0}
          role="region"
          aria-label={`Table: ${block.header.map((cell) => cell.spans.map((span) => span.text).join("")).join(", ")}`}
        >
          <table className="w-full border-collapse text-left">
            <thead className="border-b border-outline bg-surface-container-high text-label-sm text-on-surface-variant">
              <tr>
                {block.header.map((cell, index) => (
                  <th key={index} scope="col" className="px-md py-sm font-medium">
                    <Spans spans={cell.spans} />
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-outline">
              {block.rows.map((row, rowIndex) => (
                <tr key={rowIndex}>
                  {row.map((cell, index) => (
                    <td key={index} className="px-md py-sm align-top">
                      <Spans spans={cell.spans} />
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
    case "code":
      return (
        <figure className="flex flex-col gap-xs">
          {block.language !== null && (
            <figcaption className="text-label-sm text-on-surface-variant">
              {block.language === "mermaid" ? "Diagram source (Mermaid)" : block.language}
            </figcaption>
          )}
          <pre className="whitespace-pre-wrap break-words rounded border border-outline bg-surface p-md font-mono text-mono-md text-on-surface">
            <code>{block.text}</code>
          </pre>
        </figure>
      );
    case "quote":
      return (
        <blockquote className="border-l-2 border-outline pl-md text-on-surface-variant">
          <Blocks blocks={block.blocks} />
        </blockquote>
      );
    case "rule":
      return <hr className="border-outline" />;
  }
}

function Blocks({ blocks }: { blocks: TextBlock[] }) {
  return (
    <>
      {blocks.map((block, index) => (
        <Block key={index} block={block} />
      ))}
    </>
  );
}

/**
 * A plan's sections built as React elements from the API's typed plain text, with a list of
 * sections to jump to. Nothing is parsed as Markdown or rendered as HTML in the browser
 * (ADR-0066 d, ADR-0029); web links open in a new tab and plan links stay in the catalog.
 */
export function PlanText({ view }: { view: PlanTextView }) {
  return (
    <article className="flex flex-col gap-lg text-body-md text-on-surface-variant">
      <nav aria-label="Plan sections">
        <ol className="flex flex-wrap gap-x-md gap-y-xs text-label-sm">
          {view.sections.map((section) => (
            <li key={section.number}>
              <a href={`#plan-section-${String(section.number)}`} className={linkClassName}>
                {section.number}. {section.title}
              </a>
            </li>
          ))}
        </ol>
      </nav>
      {view.sections.map((section) => (
        <section
          key={section.number}
          id={`plan-section-${String(section.number)}`}
          aria-labelledby={`plan-section-${String(section.number)}-title`}
          className="flex flex-col gap-sm"
        >
          <h2
            id={`plan-section-${String(section.number)}-title`}
            className="text-title-md text-on-surface"
          >
            {section.number}. {section.title}
          </h2>
          <Blocks blocks={section.blocks} />
        </section>
      ))}
    </article>
  );
}
