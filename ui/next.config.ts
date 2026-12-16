import type { NextConfig } from "next";

/**
 * Static export only (ADR-0014): every page is built to static files that the Rust binary serves.
 * No server rendering, server actions, middleware or image optimisation.
 */
const nextConfig: NextConfig = {
  output: "export",
  trailingSlash: true,
  reactStrictMode: true,
  poweredByHeader: false,
  images: { unoptimized: true },
  productionBrowserSourceMaps: false,
};

export default nextConfig;
