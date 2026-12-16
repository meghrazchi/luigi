// Writes out/csp-manifest.json: one Content-Security-Policy per HTML file of the static export
// (ADR-0064). Next.js static export needs a few inline scripts (the React Server Components
// payload) and a few inline style attributes; they are allowed by their SHA-256 hash only, so
// the policy needs no 'unsafe-inline'. `luigi serve` sends the policy of each file as a header.
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";

const outputDirectory = path.resolve(import.meta.dirname, "..", "out");

function listHtmlFiles(directory) {
  return readdirSync(directory).flatMap((entryName) => {
    const entryPath = path.join(directory, entryName);
    if (statSync(entryPath).isDirectory()) {
      return listHtmlFiles(entryPath);
    }
    return entryName.endsWith(".html") ? [entryPath] : [];
  });
}

function sha256Source(content) {
  return `'sha256-${createHash("sha256").update(content, "utf8").digest("base64")}'`;
}

function decodeAttribute(value) {
  return value
    .replaceAll("&quot;", '"')
    .replaceAll("&#x27;", "'")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&amp;", "&");
}

export function policyForHtml(html) {
  const inlineScripts = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(
    (match) => match[1],
  );
  const styleAttributes = [...html.matchAll(/\sstyle="([^"]*)"/g)].map((match) =>
    decodeAttribute(match[1]),
  );
  const scriptHashes = [...new Set(inlineScripts.map(sha256Source))];
  const styleHashes = [...new Set(styleAttributes.map(sha256Source))];
  const styleSource =
    styleHashes.length === 0 ? "'self'" : `'self' 'unsafe-hashes' ${styleHashes.join(" ")}`;
  return [
    "default-src 'none'",
    `script-src 'self' ${scriptHashes.join(" ")}`.trim(),
    `style-src ${styleSource}`,
    "img-src 'self'",
    "font-src 'self'",
    "connect-src 'self'",
    "manifest-src 'self'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "object-src 'none'",
  ].join("; ");
}

const manifest = Object.fromEntries(
  listHtmlFiles(outputDirectory)
    .sort()
    .map((htmlPath) => [
      `/${path.relative(outputDirectory, htmlPath).split(path.sep).join("/")}`,
      policyForHtml(readFileSync(htmlPath, "utf8")),
    ]),
);
writeFileSync(
  path.join(outputDirectory, "csp-manifest.json"),
  `${JSON.stringify(manifest, null, 2)}\n`,
);
console.log(`Wrote a Content-Security-Policy for ${Object.keys(manifest).length} HTML files.`);
