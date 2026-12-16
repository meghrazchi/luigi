import Link from "next/link";

/** The eagle logo and the LUIGI word mark, linking to Overview (design brief 3.2). */
export function BrandLink() {
  return (
    <Link href="/" className="flex shrink-0 items-center gap-sm rounded-sm">
      {/* A plain img: the static export has no image optimiser, and next/image adds an inline
          style that a strict Content Security Policy would block (ADR-0064). */}
      {/* eslint-disable-next-line @next/next/no-img-element */}
      <img
        src="/luigi-logo-64.png"
        alt=""
        width={28}
        height={28}
        className="h-7 w-7 rounded-sm border border-outline object-cover"
      />
      <span className="font-headline text-headline-md tracking-tight text-on-surface">LUIGI</span>
      <span className="sr-only">, go to Overview</span>
    </Link>
  );
}
