// EVERY PAGE DRAWN AHEAD OF TIME, ITS JSON-LD, ITS MARKDOWN TWIN, THE
// APEX'S `llms.txt`, `404.html`, AND THE SERVER'S MANIFESTS: the step after
// the SSR build (docs/website-spec.md §4, §6, §9).
//
// It loads `dist-ssr/the-public-pages-drawn.js`, then for every page:
// - puts the theme script (`THEME_FIRST`, the shared chrome's) first in the head and the page's JSON-LD in
//   place of the template's empty one;
// - fills `<div id="bba">` with the drawn page;
// and writes the twins, `llms.txt`, `404.html` (`noindex`, no canonical),
// and `_pages.json`, the one manifest bba-server reads (its origins, each
// page's file, twin and noindex, and the CSP script hashes).
//
// Every replacement must match exactly once, or the build stops.

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { replaceTheOne, stripPublicIndexing } from "../the-public-pages.ts";
import {
  DOCS_URL,
  SITE_ORIGIN,
  PUBLIC_PAGES,
  SECONDARY_PUBLIC_PAGES,
  type PublicPagePath,
} from "../src/public-pages.ts";
import { X402_NETWORK } from "../src/network.ts";

const site = (file: string) => fileURLToPath(new URL(`../${file}`, import.meta.url));

const drawn = (await import(site("dist-ssr/the-public-pages-drawn.js"))) as {
  renderPage: (path: PublicPagePath) => string;
  renderNotFoundPage: () => string;
  agentCatalog: () => Record<string, unknown>;
  agentPluginManifest: () => Record<string, unknown>;
  agentPluginMcp: () => Record<string, unknown>;
  structuredDataFor: (path: PublicPagePath) => Record<string, unknown>;
  jsonInHtml: (value: unknown) => string;
  markdownFor: (path: PublicPagePath) => string;
  llmsTxt: () => string;
  THEME_FIRST: string;
  givePackages: (packages: { name: string; version: string; license: string }[]) => void;
  ORIGINS: { site: string; docs: string };
};

// What the browser build bundled, for the open-source page.
const BUNDLED = JSON.parse(readFileSync(site("dist/.vite/licenses.json"), "utf8")) as {
  name: string;
  version: string;
  identifier?: string;
}[];
drawn.givePackages(
  BUNDLED.map((entry) => ({ name: entry.name, version: entry.version, license: entry.identifier ?? "see its package" })).sort(
    (one, other) => one.name.localeCompare(other.name),
  ),
);

const EMPTY_ROOT = '<div id="bba"></div>';
const JSON_LD = /<script\s+type="application\/ld\+json">[\s\S]*?<\/script>/;
const CHARSET = /<meta charset="utf-8" \/>/;

function sha256(text: string): string {
  return `'sha256-${createHash("sha256").update(text, "utf8").digest("base64")}'`;
}

const SHADE_SCRIPT = `<script>${drawn.THEME_FIRST}</script>`;
const SCRIPT_HASHES = [sha256(drawn.THEME_FIRST)];

function write(file: string, text: string): void {
  const path = site(`dist/${file}`);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
}

function read(file: string): string {
  return readFileSync(site(`dist/${file}`), "utf8");
}

/** Checks nothing inline would need a hash this step doesn't list. */
function assertNoUnhashedInline(html: string, label: string): void {
  const inlineScripts = [...html.matchAll(/<script(?![^>]*\bsrc=)(?![^>]*application\/(?:ld\+)?json)[^>]*>([\s\S]*?)<\/script>/g)];
  for (const [, body] of inlineScripts) {
    if (body !== drawn.THEME_FIRST) {
      throw new Error(`write-the-public-pages: ${label} has an inline script with no CSP hash`);
    }
  }
  if (/<style[\s>]/.test(html) || /\sstyle="/.test(html)) {
    throw new Error(`write-the-public-pages: ${label} has inline style, which the CSP does not allow`);
  }
}

function fill(template: string, path: PublicPagePath): string {
  let html = replaceTheOne(template, CHARSET, `<meta charset="utf-8" />\n    ${SHADE_SCRIPT}`, "charsets");
  html = replaceTheOne(
    html,
    JSON_LD,
    `<script type="application/ld+json">${drawn.jsonInHtml(drawn.structuredDataFor(path))}</script>`,
    "JSON-LD blocks",
  );
  html = replaceTheOne(html, new RegExp(EMPTY_ROOT), `<div id="bba">${drawn.renderPage(path)}</div>`, "empty roots");
  assertNoUnhashedInline(html, path);
  return html;
}

// The unfilled home page, kept before the loop fills it: the 404 page is
// written from it.
const TEMPLATE = read("index.html");

const pagesManifest: Record<string, { file: string; markdown: string | null; noindex: boolean }> = {};

// The home page and the other public pages.
for (const page of PUBLIC_PAGES) {
  write(page.htmlFile, fill(read(page.htmlFile), page.path));
  pagesManifest[page.path] = { file: page.htmlFile, markdown: page.markdownPath, noindex: false };
}

// The Markdown twins and the apex's llms.txt.
for (const page of SECONDARY_PUBLIC_PAGES) {
  if (page.markdownPath) write(page.markdownPath.slice(1), drawn.markdownFor(page.path));
}
const llms = drawn.llmsTxt();
// The cap is for the file agents fetch from a published site. A build for a local http:// address
// names the installer by its longer GitHub command, so its size says nothing about that file.
if (SITE_ORIGIN.startsWith("https://") && Buffer.byteLength(llms, "utf8") > 4096) {
  throw new Error(`write-the-public-pages: llms.txt is ${Buffer.byteLength(llms, "utf8")} bytes, over the 4 KB cap`);
}
write("llms.txt", llms);

// The agent catalog (website-spec §6.1, ARD): one document under both names.
{
  const catalog = `${JSON.stringify(drawn.agentCatalog(), null, 2)}\n`;
  write(".well-known/ard.json", catalog);
  write(".well-known/ai-catalog.json", catalog);
}

// Agent Plugins 1.0.0 manifests at the site root (`plugin.json` and `mcp.json`),
// built for this origin beside the production copies at the repo root (`avive/hgy`).
write("plugin.json", `${JSON.stringify(drawn.agentPluginManifest(), null, 2)}\n`);
write("mcp.json", `${JSON.stringify(drawn.agentPluginMcp(), null, 2)}\n`);

// The 404 page: the home template, not indexed, with its own title and
// description, so a shared or crawled miss never reads as the home page.
{
  const NOT_FOUND_TITLE = "Page not found | Hyperground";
  const NOT_FOUND_LINE = "This address doesn't match a page on Hyperground.";
  let html = stripPublicIndexing(TEMPLATE);
  html = replaceTheOne(html, /<title>[^<]*<\/title>/, `<title>${NOT_FOUND_TITLE}</title>`, "titles");
  for (const [pattern, tag, what] of [
    [/<meta\s+name="description"\s+content="[^"]*"\s*\/>/, `<meta name="description" content="${NOT_FOUND_LINE}" />`, "description"],
    [/<meta\s+property="og:title"\s+content="[^"]*"\s*\/>/, `<meta property="og:title" content="${NOT_FOUND_TITLE}" />`, "og:title"],
    [/<meta\s+property="og:description"\s+content="[^"]*"\s*\/>/, `<meta property="og:description" content="${NOT_FOUND_LINE}" />`, "og:description"],
    [/<meta\s+name="twitter:title"\s+content="[^"]*"\s*\/>/, `<meta name="twitter:title" content="${NOT_FOUND_TITLE}" />`, "twitter:title"],
    [/<meta\s+name="twitter:description"\s+content="[^"]*"\s*\/>/, `<meta name="twitter:description" content="${NOT_FOUND_LINE}" />`, "twitter:description"],
  ] as const) {
    html = replaceTheOne(html, pattern, tag, what);
  }
  html = replaceTheOne(html, CHARSET, `<meta charset="utf-8" />\n    ${SHADE_SCRIPT}`, "charsets");
  html = replaceTheOne(html, JSON_LD, "", "JSON-LD blocks");
  html = replaceTheOne(html, new RegExp(EMPTY_ROOT), `<div id="bba">${drawn.renderNotFoundPage()}</div>`, "empty roots");
  assertNoUnhashedInline(html, "404");
  write("404.html", html);
}

// What bba-server reads (website-spec §9): the one manifest. The server
// checks its origins and its payment network against its own before it
// loads the site, and builds each page's Content-Security-Policy from its
// script hashes.
write(
  "_pages.json",
  `${JSON.stringify(
    {
      version: 1,
      origins: { site: SITE_ORIGIN, docs: DOCS_URL },
      x402Network: X402_NETWORK.caip2,
      scriptHashes: SCRIPT_HASHES,
      pages: pagesManifest,
      notFound: "404.html",
    },
    null,
    2,
  )}\n`,
);

console.log(
  `write-the-public-pages: ${PUBLIC_PAGES.length} pages, ${SECONDARY_PUBLIC_PAGES.length} twins, llms.txt (${Buffer.byteLength(llms, "utf8")} B), 404.html, _pages.json`,
);
