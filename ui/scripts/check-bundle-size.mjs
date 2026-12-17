// Fails when a page's first-load JavaScript is over budget (ADR-0014: under 200 KB compressed
// before the first chart), or when ECharts is part of a first load (it must load on demand).
import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { gzipSync } from "node:zlib";

const outputDirectory = path.resolve(import.meta.dirname, "..", "out");
const budgetBytes = 200 * 1024;

function listHtmlFiles(directory) {
  return readdirSync(directory).flatMap((entryName) => {
    const entryPath = path.join(directory, entryName);
    if (statSync(entryPath).isDirectory()) {
      return listHtmlFiles(entryPath);
    }
    return entryName.endsWith(".html") ? [entryPath] : [];
  });
}

const gzipSizeCache = new Map();
function gzipSize(content) {
  return gzipSync(content, { level: 9 }).length;
}

function chunkSize(scriptPath) {
  if (!gzipSizeCache.has(scriptPath)) {
    const content = readFileSync(path.join(outputDirectory, scriptPath));
    gzipSizeCache.set(scriptPath, {
      size: gzipSize(content),
      hasEcharts: /_echarts_instance_/.test(content.toString("utf8")),
    });
  }
  return gzipSizeCache.get(scriptPath);
}

let failed = false;
const rows = listHtmlFiles(outputDirectory)
  .sort()
  .map((htmlPath) => {
    const html = readFileSync(htmlPath, "utf8");
    // `nomodule` scripts are legacy polyfills that modern browsers never download.
    const scriptTags = [...html.matchAll(/<script[^>]*\bsrc="([^"]+)"[^>]*>/g)].filter(
      (match) => !/\bnomodule\b/i.test(match[0]),
    );
    const scriptPaths = [...new Set(scriptTags.map((match) => match[1]))]
      .filter((scriptPath) => scriptPath.startsWith("/_next/"))
      .map((scriptPath) => scriptPath.split("?")[0]);
    const inlineBytes = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)]
      .map((match) => gzipSize(Buffer.from(match[1], "utf8")))
      .reduce((total, size) => total + size, 0);
    const chunks = scriptPaths.map(chunkSize);
    const totalBytes = chunks.reduce((total, chunk) => total + chunk.size, inlineBytes);
    const pagePath = `/${path.relative(outputDirectory, htmlPath).split(path.sep).join("/")}`;
    const hasEcharts = chunks.some((chunk) => chunk.hasEcharts);
    if (totalBytes > budgetBytes || hasEcharts) {
      failed = true;
    }
    return {
      page: pagePath,
      "first load (KB gzip)": (totalBytes / 1024).toFixed(1),
      echarts: hasEcharts ? "YES" : "no",
    };
  });

console.table(rows);
console.log(
  `Budget: ${(budgetBytes / 1024).toFixed(0)} KB gzip per page, ECharts never in a first load.`,
);
if (failed) {
  console.error("Bundle budget exceeded or ECharts found in a first load.");
  process.exit(1);
}
