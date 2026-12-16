import Link from "next/link";

import { ErrorState } from "@/design-system/state-block/StateBlock";

/** The 404 page of the static export (design brief 4.29). */
export default function NotFoundPage() {
  return (
    <>
      <ErrorState
        placement="page"
        title="Page not found"
        reason="There is no page at this address in Luigi."
        fix="Check the address, or go back to the Overview."
      />
      <Link href="/" className="self-center text-label-lg text-telemetry-blue hover:underline">
        Go to Overview
      </Link>
    </>
  );
}
