import { PageHeader } from "@/components/page-header/PageHeader";
import { EmptyState } from "@/design-system/state-block/StateBlock";

/** Props of {@link PlaceholderPage}. */
export interface PlaceholderPageProps {
  title: string;
  /** The page's job in one sentence (design brief 2.1). */
  job: string;
}

/**
 * A page of the shell whose screen is not built yet. It shows no data, real or invented
 * (ADR-0063), and says so plainly.
 */
export function PlaceholderPage({ title, job }: PlaceholderPageProps) {
  return (
    <>
      <PageHeader title={title} job={job} />
      <EmptyState
        icon="construction"
        title="This page is not built yet"
        description="It arrives in Phase 6 of the roadmap. Until then, the Luigi CLI and MCP server cover it."
      />
    </>
  );
}
