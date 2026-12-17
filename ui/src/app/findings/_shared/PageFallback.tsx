import { PageHeader } from "@/components/page-header/PageHeader";
import { Skeleton } from "@/design-system/skeleton/Skeleton";

/** Props of {@link PageFallback}. */
export interface PageFallbackProps {
  title: string;
  job: string;
}

/**
 * What a findings page shows while its code loads: the title and job of the page and a skeleton.
 * The pages load their code on demand to stay inside the first-load budget (ADR-0014).
 */
export function PageFallback({ title, job }: PageFallbackProps) {
  return (
    <div className="flex flex-col gap-lg">
      <PageHeader title={title} job={job} />
      <Skeleton label={`Loading ${title.toLowerCase()}`} className="h-48 w-full" />
    </div>
  );
}
