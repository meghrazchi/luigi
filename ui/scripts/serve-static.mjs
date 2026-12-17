// A tiny static server for the Playwright smoke tests: serves out/ like `luigi serve` will,
// with the per-page Content-Security-Policy from out/csp-manifest.json, so the tests fail on
// any CSP violation. Not used in production.
import { createReadStream, existsSync, readFileSync, statSync } from "node:fs";
import { createServer } from "node:http";
import path from "node:path";

const outputDirectory = path.resolve(import.meta.dirname, "..", "out");
const port = Number(process.env.PORT ?? "4173");
const cspManifest = JSON.parse(
  readFileSync(path.join(outputDirectory, "csp-manifest.json"), "utf8"),
);

const contentTypes = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json",
  ".txt": "text/plain; charset=utf-8",
  ".png": "image/png",
  ".woff2": "font/woff2",
  ".woff": "font/woff",
};

function resolveFile(urlPath) {
  const decoded = decodeURIComponent(urlPath.split("?")[0]);
  const candidate = path.normalize(path.join(outputDirectory, decoded));
  if (!candidate.startsWith(outputDirectory)) {
    return undefined;
  }
  if (existsSync(candidate) && statSync(candidate).isDirectory()) {
    const indexFile = path.join(candidate, "index.html");
    return existsSync(indexFile) ? indexFile : undefined;
  }
  return existsSync(candidate) ? candidate : undefined;
}

createServer((request, response) => {
  const filePath = resolveFile(request.url ?? "/") ?? path.join(outputDirectory, "404.html");
  const status = filePath.endsWith(`${path.sep}404.html`) ? 404 : 200;
  const relativePath = `/${path.relative(outputDirectory, filePath).split(path.sep).join("/")}`;
  const headers = {
    "Content-Type": contentTypes[path.extname(filePath)] ?? "application/octet-stream",
    "X-Content-Type-Options": "nosniff",
  };
  if (cspManifest[relativePath] !== undefined) {
    headers["Content-Security-Policy"] = cspManifest[relativePath];
  }
  response.writeHead(status, headers);
  createReadStream(filePath).pipe(response);
}).listen(port, "127.0.0.1", () => {
  console.log(`Serving ${outputDirectory} on http://127.0.0.1:${port}`);
});
