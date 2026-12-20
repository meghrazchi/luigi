"use client";

import { lazy, Suspense, type ComponentType, type ReactNode } from "react";

/**
 * A page whose view loads on demand, so each page's first load holds only the app shell and this
 * small wrapper (ADR-0064 budget). The view renders in the browser only: the static prerender
 * stops at the API session gate, which waits for the token, so it never reaches the view.
 * Plain `React.lazy` and `Suspense`, not `next/dynamic`, which adds about 2 KB to every page.
 */
export function lazyPage(load: () => Promise<ComponentType>, fallback: ReactNode): ComponentType {
  const View = lazy(() => load().then((component) => ({ default: component })));
  function LazyPage() {
    return (
      <Suspense fallback={fallback}>
        <View />
      </Suspense>
    );
  }
  return LazyPage;
}
