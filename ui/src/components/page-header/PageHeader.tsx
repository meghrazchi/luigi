import type { ReactNode } from "react";

/** Props of {@link PageHeader}. */
export interface PageHeaderProps {
  /** The page title (the only `h1`). Never target content. */
  title: string;
  /** The page's job in one sentence (design brief 2.1). */
  job: string;
  /** The one primary action, and secondary actions (ADR-0015). */
  actions?: ReactNode;
}

/** The title row of every page in the designs: `h1`, the job sentence and the actions. */
export function PageHeader({ title, job, actions }: PageHeaderProps) {
  return (
    <section className="flex flex-col justify-between gap-md md:flex-row md:items-center">
      <div>
        <h1 className="font-headline text-headline-lg text-on-surface">{title}</h1>
        <p className="text-body-md text-on-surface-variant">{job}</p>
      </div>
      {actions !== undefined && (
        <div className="flex items-center gap-sm self-start">{actions}</div>
      )}
    </section>
  );
}
