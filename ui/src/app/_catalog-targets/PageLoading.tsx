import { Skeleton } from "@/design-system/skeleton/Skeleton";

/**
 * Shown while a page's code loads. The page views load on demand so that each first load stays
 * within the 200 KB budget (ADR-0014) on top of the app shell.
 */
export function PageLoading() {
  return <Skeleton label="Loading the page" className="h-64 w-full" />;
}
