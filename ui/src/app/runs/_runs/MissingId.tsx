import Link from "next/link";

import { EmptyState } from "@/design-system/state-block/StateBlock";

/** The page opened without the ID it needs, such as `/runs/run/` without `?id=`. */
export function MissingId({ title, description }: { title: string; description: string }) {
  return (
    <div className="flex flex-col gap-md">
      <EmptyState placement="page" icon="search" title={title} description={description} />
      <Link href="/runs/" className="self-center text-label-lg text-telemetry-blue hover:underline">
        Go to Runs
      </Link>
    </div>
  );
}
