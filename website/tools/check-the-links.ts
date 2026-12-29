// THE LINK CHECK: reads every page the site serves, as a live server answers
// it, collects every address in it, and asks for each one. Every address
// must answer 200, after redirects.
//
//   node tools/check-the-links.ts [--remap-canonical-to-local] [origin] [path …]
//
// Pass `--remap-canonical-to-local` (or `CHECK_LINKS_REMAP_CANONICAL_TO_LOCAL=1`)
// ONLY when checking a production-targeted bundle against a local loopback server
// before the release switch (for example, with `--downloads-dir`). Without that
// explicit opt-in, every canonical URL is verified against its real destination.
//
// The origin defaults to the one the build used (`_pages.json`). Given
// paths, it reads those pages instead (the docs' explainers, say). It reads
// each public page, the 404 page, every Markdown twin, `llms.txt` and
// `sitemap.xml`, and collects the addresses in `href`, `src` and `content`
// attributes, JSON-LD, Markdown links and the bare addresses in the text.
// A placeholder in an address (`{query}`, `…`) is filled with a word, an
// address that runs into a `<placeholder>` is left out, a fragment is
// dropped, and `/mcp` is asked with a POST, the only method it takes.
// Vocabularies and namespaces (schema.org, sitemaps.org, the SVG and XHTML
// namespaces) are not links and are skipped, and so is `mailto:`. Two sites
// refuse every script (`REFUSES_SCRIPTS`), so their addresses aren't asked for.

import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

interface PagesManifest {
  origins: { site: string; docs: string };
  pages: Record<string, { file: string; markdown: string | null; noindex: boolean }>;
}

const WEB_DIST = fileURLToPath(new URL("../dist", import.meta.url));
const SITE_DIST = fileURLToPath(new URL("../../site-dist", import.meta.url));
const MANIFEST_PATH = existsSync(`${WEB_DIST}/_pages.json`)
  ? `${WEB_DIST}/_pages.json`
  : `${SITE_DIST}/_pages.json`;
const manifest: PagesManifest = JSON.parse(readFileSync(MANIFEST_PATH, "utf8"));
const CLI_ARGS = process.argv.slice(2);
const REMAP_CANONICAL_OPT_IN =
  CLI_ARGS.includes("--remap-canonical-to-local") ||
  process.env.CHECK_LINKS_REMAP_CANONICAL_TO_LOCAL === "1";
const POSITIONAL_ARGS = CLI_ARGS.filter((arg) => arg !== "--remap-canonical-to-local");
const CANONICAL_ORIGIN = manifest.origins.site.replace(/\/+$/, "");
const ORIGIN = (POSITIONAL_ARGS[0] ?? manifest.origins.site).replace(/\/+$/, "");
const CANONICAL_URL = new URL(CANONICAL_ORIGIN);
const LIVE_URL = new URL(ORIGIN);
const CANONICAL_HOST_ORIGIN = CANONICAL_URL.origin;
const LIVE_HOST_ORIGIN = LIVE_URL.origin;
const IS_LOOPBACK_ORIGIN =
  LIVE_URL.hostname === "127.0.0.1" ||
  LIVE_URL.hostname === "localhost" ||
  LIVE_URL.hostname === "::1" ||
  LIVE_URL.hostname === "[::1]";
if (REMAP_CANONICAL_OPT_IN && !IS_LOOPBACK_ORIGIN) {
  console.error(
    `check-the-links: --remap-canonical-to-local is only allowed for a loopback origin (got ${ORIGIN})`,
  );
  process.exit(2);
}
// Only when explicitly requested in local pre-switch mode against a loopback origin,
// remap canonical `manifest.origins.site` URLs to `ORIGIN` so `/install.sh`,
// `/hgy/...`, and `/docs/...` are checked live against the local server instead
// of hitting the older production host (design doc 17 §6). Otherwise verify
// canonical destinations verbatim so staging or production checks never mask
// broken canonical links.
function remapCanonicalOrigin(address: string): string {
  if (!REMAP_CANONICAL_OPT_IN || LIVE_HOST_ORIGIN === CANONICAL_HOST_ORIGIN) return address;
  const parsed = new URL(address);
  if (parsed.origin !== CANONICAL_HOST_ORIGIN) return address;
  return `${ORIGIN}${parsed.pathname}${parsed.search}${parsed.hash}`;
}
const NOT_LINKS = [
  /^https?:\/\/schema\.org\b/,
  /^https?:\/\/www\.sitemaps\.org\/schemas\//,
  /^https?:\/\/www\.w3\.org\/(2000\/svg|1999\/xhtml)/,
  /^mailto:/,
];
// These sites answer 403 to every script, whether the address is right or wrong,
// so asking them says nothing about our link.
const REFUSES_SCRIPTS = new Set(["www.producthunt.com", "mcpservers.org"]);
const ADDRESS = /https?:\/\/[^\s"'<>()`\]]+/g;
// `…/search?q=<subject>` is a pattern the reader completes, not an address:
// `ADDRESS` stops at the `<`, so the check would ask for half of it. A closing
// tag, such as `</loc>` in a sitemap, isn't a placeholder.
const PLACEHOLDER = /^<[\w -]+>/;
const RELEASE_BASE = "HGY_RELEASE_BASE_URL=";

const ASKED = POSITIONAL_ARGS.slice(1);
const sources = ASKED.length > 0 ? ASKED : [
  ...Object.keys(manifest.pages),
  ...Object.values(manifest.pages).flatMap((page) => (page.markdown ? [page.markdown] : [])),
  "/index.md",
  "/llms.txt",
  "/sitemap.xml",
  "/sitemap-site.xml",
  "/this-page-does-not-exist/",
];

/** The addresses a page names. In HTML: its links (`href`, `src`), its
 *  meta tags' `content` and its JSON-LD; text in the page, code examples
 *  among it, isn't a link. In Markdown, text and XML: every address. */
function addressesIn(body: string, base: string, html: boolean): string[] {
  const found = new Set<string>();
  const bare = (text: string) => {
    for (const match of text.matchAll(ADDRESS)) {
      const end = (match.index ?? 0) + match[0].length;
      if (PLACEHOLDER.test(text.slice(end, end + 80))) continue;
      const address = match[0].replace(/[.,;:&]+$/, "").replaceAll("&amp;", "&");
      // A release directory given to the installer (`HGY_RELEASE_BASE_URL=…`)
      // is a base, not a page: GitHub answers 404 for the directory itself.
      // Ask for the file install.sh fetches from it first instead.
      const releaseBase = text.slice(Math.max(0, (match.index ?? 0) - RELEASE_BASE.length), match.index).endsWith(RELEASE_BASE);
      found.add(releaseBase ? `${address.replace(/\/+$/, "")}/SHA384SUMS` : address);
    }
  };
  if (!html) {
    bare(body);
    return [...found];
  }
  for (const match of body.matchAll(/\b(?:href|src)="([^"]+)"/g)) {
    found.add(new URL((match[1] ?? "").replaceAll("&amp;", "&"), base).href);
  }
  for (const match of body.matchAll(/<meta\b[^>]*\bcontent="(https?:[^"]+)"/g)) bare(match[1] ?? "");
  for (const match of body.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)) bare(match[1] ?? "");
  return [...found];
}

function askable(address: string): string {
  const url = new URL(remapCanonicalOrigin(address).replaceAll("{query}", "heat").replaceAll("…", "heat").replaceAll("%E2%80%A6", "heat"));
  url.hash = "";
  return url.href;
}

async function status(address: string): Promise<string> {
  const url = new URL(address);
  const init: RequestInit =
    url.pathname === "/mcp" || url.pathname.endsWith("/docs/mcp")
      ? {
          method: "POST",
          headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
        }
      : { headers: { accept: "text/html,*/*;q=0.8" } };
  // The server limits how fast one address may read (429 with Retry-After):
  // a checker is a guest, so it waits and asks again, a few times.
  for (let attempt = 0; ; attempt += 1) {
    try {
      const answer = await fetch(address, { ...init, redirect: "follow" });
      await answer.arrayBuffer();
      if (answer.status === 429 && attempt < 6) {
        const wait = Number(answer.headers.get("retry-after") ?? "1");
        await new Promise((done) => setTimeout(done, Math.min(Math.max(wait, 1), 30) * 1000));
        continue;
      }
      return `${answer.status}${answer.redirected ? ` (redirected to ${answer.url})` : ""}`;
    } catch (error) {
      return `no answer (${(error as Error).cause ?? error})`;
    }
  }
}

const seenIn = new Map<string, Set<string>>();
// THE WORDMARK GOES HOME: on every page, the header's wordmark must land on
// the website's home page itself, never be sent on to the docs.
const homeLinks = new Map<string, Set<string>>();
for (const source of sources) {
  let answer = await fetch(`${ORIGIN}${source}`, { headers: { accept: "text/html,*/*;q=0.8" } });
  for (let attempt = 0; answer.status === 429 && attempt < 6; attempt += 1) {
    const wait = Number(answer.headers.get("retry-after") ?? "1");
    await new Promise((done) => setTimeout(done, Math.min(Math.max(wait, 1), 30) * 1000));
    answer = await fetch(`${ORIGIN}${source}`, { headers: { accept: "text/html,*/*;q=0.8" } });
  }
  const body = await answer.text();
  const expected = source === "/this-page-does-not-exist/" ? 404 : 200;
  if (answer.status !== expected) {
    console.log(`FAIL ${source}: answered ${answer.status}, expected ${expected}`);
    process.exitCode = 1;
  }
  const html = (answer.headers.get("content-type") ?? "").includes("text/html");
  const home = /<a class="hg-wordmark" href="([^"]+)"/.exec(body)?.[1];
  if (html && home) {
    const target = remapCanonicalOrigin(new URL(home.replaceAll("&amp;", "&"), `${ORIGIN}${source}`).href);
    if (!homeLinks.has(target)) homeLinks.set(target, new Set());
    homeLinks.get(target)!.add(source);
  }
  for (const address of addressesIn(body, `${ORIGIN}${source}`, html)) {
    if (NOT_LINKS.some((rule) => rule.test(address))) continue;
    const key = askable(address);
    if (REFUSES_SCRIPTS.has(new URL(key).hostname)) continue;
    if (!seenIn.has(key)) seenIn.set(key, new Set());
    seenIn.get(key)!.add(source);
  }
}

// A few requests at a time, so the check stays under the server's read
// budget instead of measuring it.
async function inTurn<T, R>(items: T[], width: number, work: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: width }, async () => {
      while (next < items.length) {
        const index = next++;
        out[index] = await work(items[index]!);
      }
    }),
  );
  return out;
}
const results = await inTurn([...seenIn.keys()].sort(), 4, async (address) => [address, await status(address)] as const);
let failed = 0;
for (const [address, answer] of results) {
  const ok = answer.startsWith("200");
  if (!ok) failed += 1;
  console.log(`${ok ? "ok  " : "FAIL"} ${answer.padEnd(3)}  ${address}${ok ? "" : `   (in ${[...seenIn.get(address)!].join(", ")})`}`);
}
for (const [home, pages] of homeLinks) {
  const answer = await fetch(home, { headers: { accept: "text/html" }, redirect: "follow" }).catch(() => null);
  const landed = answer ? new URL(answer.url) : null;
  const ok = answer?.status === 200 && landed?.origin === new URL(home).origin && landed.pathname === new URL(home).pathname;
  if (!ok) failed += 1;
  console.log(
    `${ok ? "ok  " : "FAIL"} home link ${home} ${ok ? "lands on the home page" : `lands on ${answer ? `${answer.status} ${answer.url}` : "nothing"}`}${ok ? "" : `   (in ${[...pages].join(", ")})`}`,
  );
}
console.log(`check-the-links: ${results.length} addresses from ${sources.length} sources, ${failed} failed`);
if (failed > 0) process.exitCode = 1;
