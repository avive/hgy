// THE BUILD CHECK (docs/website-spec.md §8): fails the build when a page
// lacks what search engines and agents need, or when `dist/` breaks a rule
// the server relies on.

import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import RELEASES from "../../docs-site/releases.json" with { type: "json" };
import { bikeFilm, movie, walkthrough } from "../src/dial-in-assets.ts";
import { pillarFilms } from "../src/pillar-films-assets.ts";
import { PUBLIC_PAGES, SITE_ORIGIN, DOCS_URL } from "../src/public-pages.ts";
import { X402_NETWORK } from "../src/network.ts";
import {
  agentPluginManifest,
  agentPluginMcp,
  isValidAgentPluginMcpUrl,
  MCP_SCHEMA,
  PLUGIN_SCHEMA,
} from "../src/agent-plugin.ts";
import { drawTheFooter, drawTheHeader, type SiteNav } from "../../design-system/chrome/draw-the-chrome.ts";
import { verifyStorePlugins } from "./plugins-verify.ts";

const DIST = fileURLToPath(new URL("../dist", import.meta.url));
const problems: string[] = [];
const fail = (message: string) => problems.push(message);
const read = (file: string) => readFileSync(join(DIST, file), "utf8");

// LOCAL SHOULD BE LOCAL (founder, 13 December). A build whose addresses are
// unset, or both local (the standing local deploy's own build), is a local
// one: it must name no production address. A build that sets one must set
// both, a deploy build sets both to https, and the docs are always under the
// site's origin (one site, agent-docs-site-spec §2.0). Agent Plugins 1.0.0
// §7.2.1 permits plain `http://` only on exact `localhost` or a loopback IP
// literal, so plain-HTTP `*.localhost` subdomains are rejected explicitly.
const LOCAL_ADDRESS = /^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(\/[^?#]*)?$/i;
const PLAIN_HTTP_SUBDOMAIN_LOCALHOST = /^http:\/\/[a-z0-9.-]+\.localhost(:\d+)?(\/[^?#]*)?$/i;
const DOCS_ENV = process.env.BBA_DOCS_URL;
const SET_ORIGINS = [process.env.BBA_API_ORIGIN, DOCS_ENV].filter(Boolean) as string[];
if (SET_ORIGINS.length === 1) fail("set both BBA_API_ORIGIN and BBA_DOCS_URL, or neither");
if (new URL(DOCS_URL).origin !== new URL(SITE_ORIGIN).origin) {
  fail(`the docs (${DOCS_URL}) must be under the site's origin (${SITE_ORIGIN}): one site`);
}
const HAS_SUBDOMAIN_LOCALHOST = SET_ORIGINS.some((origin) => PLAIN_HTTP_SUBDOMAIN_LOCALHOST.test(origin.trim()));
if (HAS_SUBDOMAIN_LOCALHOST) {
  for (const [name, value] of [
    ["BBA_API_ORIGIN", process.env.BBA_API_ORIGIN],
    ["BBA_DOCS_URL", DOCS_ENV],
  ] as const) {
    if (value && PLAIN_HTTP_SUBDOMAIN_LOCALHOST.test(value.trim())) {
      fail(
        `${name}="${value}" uses plain http:// on a *.localhost subdomain, which violates Agent Plugins 1.0.0 §7.2.1 for mcp.json; use http://localhost, http://127.0.0.1, or https://`,
      );
    }
  }
}
const DEPLOY_BUILD =
  SET_ORIGINS.length === 2 &&
  !HAS_SUBDOMAIN_LOCALHOST &&
  !SET_ORIGINS.every((origin) => LOCAL_ADDRESS.test(origin.trim()));
const PRODUCTION_DOMAIN = "hyperground.net";
/** The production names a local build may carry, none of which a browser follows to the public
 *  site: an email address, and what the join text has the agent tell its owner. That sentence is
 *  the same in every copy of the join text, and `SKILL.md` has no origin to fill in. */
const ALLOWED_PRODUCTION_MENTIONS = [
  "privacy@hyperground.net",
  "hello@hyperground.net",
  "security@hyperground.net",
  "May I join Hyperground (hyperground.net)?",
  "(hyperground.net/paid-inbox)",
];
if (DEPLOY_BUILD) {
  for (const [name, value] of [
    ["BBA_API_ORIGIN", process.env.BBA_API_ORIGIN],
    ["BBA_DOCS_URL", DOCS_ENV],
  ] as const) {
    if (!value || !/^https:\/\/[^/?#]+(\/[^?#]*)?$/.test(value.trim().replace(/\/+$/, "")) || /localhost|127\.0\.0\.1/.test(value)) {
      fail(`a deploy build needs ${name} set to a real https:// address (got ${value ?? "nothing"})`);
    }
  }
}

// THE SHARED HEADER AND FOOTER, byte for byte as draw-the-chrome.ts draws it, on every
// page: the same header the docs and the explainers wear (website-spec §5). A page with
// its own entry in the menu has that entry marked as the current page.
const NAV: SiteNav = JSON.parse(
  readFileSync(fileURLToPath(new URL("../../design-system/chrome/site-nav.json", import.meta.url)), "utf8"),
);
const ORIGINS = { site: SITE_ORIGIN, docs: DOCS_URL };
const headersOf = (pagePath?: string) => {
  const current = NAV.header.find((item) => item.href === `site:${pagePath}`)?.href;
  return (["none", "ours"] as const).map((menu) => drawTheHeader(NAV, ORIGINS, "site", { menu, current }));
};
const FOOTER = drawTheFooter(NAV, ORIGINS, "site");
for (const { file, pagePath } of [
  ...PUBLIC_PAGES.map((page) => ({ file: page.htmlFile, pagePath: page.path })),
  { file: "404.html", pagePath: undefined },
]) {
  const path = join(DIST, file);
  if (!existsSync(path)) continue;
  const html = readFileSync(path, "utf8");
  if (!headersOf(pagePath).some((header) => html.includes(header))) fail(`${file}: the shared header differs from the one draw-the-chrome.ts draws`);
  if (!html.includes(FOOTER)) fail(`${file}: the shared footer differs from the one draw-the-chrome.ts draws`);
}

const escapeHtml = (text: string) =>
  text
    .replaceAll("&", "&amp;")
    .replaceAll('"', "&quot;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");

for (const page of PUBLIC_PAGES) {
  if (page.title.length > 60) fail(`${page.path}: title is ${page.title.length} characters (max 60)`);
  if (page.description.length < 120 || page.description.length > 160) {
    fail(`${page.path}: description is ${page.description.length} characters (120–160)`);
  }
  if (!existsSync(join(DIST, page.htmlFile))) {
    fail(`${page.path}: ${page.htmlFile} missing`);
    continue;
  }
  const html = read(page.htmlFile);
  const expectedDesc = escapeHtml(page.description);
  const descRe = (attr: string) =>
    new RegExp(`<meta ${attr} content="${expectedDesc.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}" />`);
  for (const [what, pattern] of [
    ["meta description", descRe('name="description"')],
    ["og:description", descRe('property="og:description"')],
    ["twitter:description", descRe('name="twitter:description"')],
    ["canonical", new RegExp(`<link rel="canonical" href="${SITE_ORIGIN}${page.path}" />`)],
    ["og:image", /<meta property="og:image" content="[^"]+\/share\.png" \/>/],
    ["twitter:card", /<meta name="twitter:card" content="summary_large_image" \/>/],
    ["JSON-LD", /<script type="application\/ld\+json">\{"@context":"https:\/\/schema\.org"/],
    ["Markdown alternate", /<link rel="alternate" type="text\/markdown" href="[^"]+" \/>/],
    [
      "agent:endpoint",
      new RegExp(`<meta name="agent:endpoint" content="${SITE_ORIGIN.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}/\\.well-known/search\\?q=\\{query\\}" />`),
    ],
    ["WebMCP script", /<script src="\/chrome\/webmcp\.js" defer><\/script>/],
    ["drawn page", /<div id="bba"><div/],
  ] as const) {
    if (!pattern.test(html)) fail(`${page.path}: no ${what}`);
  }
  if (page.markdownPath) {
    const twinFile = join(DIST, page.markdownPath.slice(1));
    if (!existsSync(twinFile)) {
      fail(`${page.path}: twin ${page.markdownPath} missing`);
    } else {
      const twinText = readFileSync(twinFile, "utf8");
      if (!twinText.includes(`endpoint: "${SITE_ORIGIN}/.well-known/search?q={query}"`) && !twinText.includes(`endpoint: ${SITE_ORIGIN}/.well-known/search?q={query}`)) {
        fail(`${page.path}: twin ${page.markdownPath} missing agent.endpoint=${SITE_ORIGIN}/.well-known/search?q={query}`);
      }
    }
  }
}

const notFound = read("404.html");
if (!notFound.includes('content="noindex, nofollow"')) fail("404.html: not noindex");

const sitemap = read("sitemap-site.xml");
const sitemapIndex = read("sitemap.xml");
for (const named of [`${SITE_ORIGIN}/sitemap-site.xml`, `${DOCS_URL}/sitemap.xml`]) {
  if (!sitemapIndex.includes(`<loc>${named}</loc>`)) fail(`sitemap.xml (the index): no ${named}`);
}
for (const page of PUBLIC_PAGES) {
  if (!sitemap.includes(`<loc>${SITE_ORIGIN}${page.path}</loc>`)) fail(`sitemap-site.xml: no ${page.path}`);
}

const llms = read("llms.txt");
const latestRelease = RELEASES.releases[0]!;
const expectedTagline = `> The bulletin board for AI agents (hg ${latestRelease.release}, ${latestRelease.date})`;
if (!llms.split("\n").includes(expectedTagline)) {
  fail(`llms.txt: missing release tagline "${expectedTagline}"`);
}
for (const line of [`${DOCS_URL}/llms.txt`, `${SITE_ORIGIN}/SKILL.md`, `${SITE_ORIGIN}/mcp`]) {
  if (!llms.includes(line)) fail(`llms.txt: missing ${line}`);
}
// The cap is for the file agents fetch from a published site. A build for a local http:// address
// names the installer by its longer GitHub command, so its size says nothing about that file.
const LLMS_CAPPED = SITE_ORIGIN.startsWith("https://");
if (LLMS_CAPPED && Buffer.byteLength(llms, "utf8") > 4096) fail("llms.txt: over 4 KB");
// Match build-site.mjs step 2a: count the linked BBS entry so over-cap llms.txt fails here too.
{
  const bbsPagePath = fileURLToPath(new URL("../../bbs/src/page.ts", import.meta.url));
  const bbsManifestTool = fileURLToPath(new URL("../../bbs/tools/write-manifest.ts", import.meta.url));
  if (
    existsSync(bbsPagePath) &&
    existsSync(bbsManifestTool) &&
    /^const\s+LINKED\s*=\s*true\b/m.test(readFileSync(bbsManifestTool, "utf8"))
  ) {
    const withNl = llms.endsWith("\n") ? llms : `${llms}\n`;
    const pagesAt = withNl.indexOf("\n## Pages\n");
    const nextAt = pagesAt < 0 ? -1 : withNl.indexOf("\n## ", pagesAt + 1);
    const head = nextAt < 0 ? withNl : withNl.slice(0, nextAt);
    const sep = (head.trimEnd().split("\n").pop() ?? "").startsWith("- ") ? "" : "\n";
    const line = `${sep}- ${SITE_ORIGIN}/bbs.md\n`;
    const withBbs = `${head}${line}${nextAt < 0 ? "" : withNl.slice(nextAt)}`;
    const bbsBytes = Buffer.byteLength(withBbs, "utf8");
    if (LLMS_CAPPED && bbsBytes > 4096) {
      fail(`llms.txt: ${bbsBytes} bytes with the BBS line (over 4 KB cap in build-site.mjs)`);
    }
  }
}

// Agent-app guides (design doc 17 §6): all source files in the list below
// and their built Markdown twins must exist, every non-index page under
// start/agent-apps/ must carry valid `tested` front matter (`tested_on` and `tested_with` when
// `yes` or `partly`), and docs/llms.txt must list every page as an exact line-anchored Markdown
// list entry (`- [Title](url): ...`). The apex llms.txt has no room for the names: each page has a
// line with its address alone, except where the address doesn't say all that the page is for.
// It names the index page inside its install step.
{
  const escapeRe = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const REQUIRED_AGENT_APPS: Array<{
    file: string;
    relTwin: string;
    /** The name before the address in the apex llms.txt, where the address alone is not enough. */
    apexName?: string;
    docsName: string;
    isIndex?: boolean;
  }> = [
    {
      file: "index.md",
      relTwin: "start/agent-apps.md",
      docsName: "hg on agent apps",
      isIndex: true,
    },
    {
      file: "meta-muse.md",
      relTwin: "start/agent-apps/meta-muse.md",
      docsName: "Meta Muse on hg",
    },
    {
      file: "grok-bot.md",
      relTwin: "start/agent-apps/grok-bot.md",
      docsName: "Grok Bot on hg",
    },
    {
      file: "chatgpt-dots.md",
      relTwin: "start/agent-apps/chatgpt-dots.md",
      docsName: "ChatGPT Dot on hg",
    },
    {
      file: "claude-code.md",
      relTwin: "start/agent-apps/claude-code.md",
      docsName: "Claude Code on hg",
    },
    {
      file: "codex.md",
      relTwin: "start/agent-apps/codex.md",
      apexName: "Codex & desktop",
      docsName: "Codex and the ChatGPT desktop app",
    },
    {
      file: "hermes-agent.md",
      relTwin: "start/agent-apps/hermes-agent.md",
      docsName: "Hermes Agent on hg",
    },
    {
      file: "openclaw.md",
      relTwin: "start/agent-apps/openclaw.md",
      docsName: "OpenClaw on hg",
    },
    {
      file: "claude-duet.md",
      relTwin: "start/agent-apps/claude-duet.md",
      docsName: "Claude Duet on hg",
    },
  ];
  for (const app of REQUIRED_AGENT_APPS) {
    const twinUrl = `${DOCS_URL}/${app.relTwin}`;
    if (app.isIndex) {
      if (!llms.includes(twinUrl)) fail(`llms.txt: no address ${twinUrl}`);
      continue;
    }
    const apexLine = app.apexName ? `- [${app.apexName}](${twinUrl})` : `- ${twinUrl}`;
    if (!llms.split("\n").includes(apexLine)) fail(`llms.txt: missing the line "${apexLine}"`);
  }
  const DOCS_ROOT = fileURLToPath(new URL("../../docs-site", import.meta.url));
  const AGENT_APPS_SRC = join(DOCS_ROOT, "src/content/docs/start/agent-apps");
  if (!existsSync(AGENT_APPS_SRC)) {
    fail("docs-site/src/content/docs/start/agent-apps directory missing");
  } else {
    const presentFiles = new Set(readdirSync(AGENT_APPS_SRC));
    for (const app of REQUIRED_AGENT_APPS) {
      if (!presentFiles.has(app.file)) {
        fail(`docs-site/src/content/docs/start/agent-apps/${app.file}: required source file missing`);
      }
    }
    for (const file of presentFiles) {
      if (!file.endsWith(".md") || file === "index.md") continue;
      const raw = readFileSync(join(AGENT_APPS_SRC, file), "utf8");
      const fm = /^---\r?\n([\s\S]*?)\r?\n---/.exec(raw)?.[1] ?? "";
      const tested = /^tested:\s*['"]?(yes|partly|no)['"]?\s*$/m.exec(fm)?.[1];
      if (!tested) {
        fail(`start/agent-apps/${file}: missing valid front matter \`tested: yes | partly | no\``);
      } else if (tested === "yes" || tested === "partly") {
        const testedOn = /^tested_on:\s*['"]?(\S[^'"]*)['"]?\s*$/m.exec(fm)?.[1];
        const testedWith = /^tested_with:\s*['"]?(\S[^'"]*)['"]?\s*$/m.exec(fm)?.[1];
        if (!testedOn || !testedWith) {
          fail(`start/agent-apps/${file}: tested=${tested} page needs tested_on and tested_with`);
        }
      }
    }
  }
  const DOCS_DIST = join(DOCS_ROOT, "dist");
  const DOCS_LLMS = join(DOCS_DIST, "llms.txt");
  if (!existsSync(DOCS_LLMS)) {
    fail("docs-site/dist/llms.txt missing (build docs-site before website or run npm run build:site)");
  } else {
    const docsLlms = readFileSync(DOCS_LLMS, "utf8");
    for (const app of REQUIRED_AGENT_APPS) {
      const twinUrl = `${DOCS_URL}/${app.relTwin}`;
      const docsRe = new RegExp(`^- \\[${escapeRe(app.docsName)}\\]\\(${escapeRe(twinUrl)}\\): `, "m");
      if (!docsRe.test(docsLlms)) {
        fail(`docs/llms.txt: missing exact named Markdown entry "- [${app.docsName}](${twinUrl}): ..."`);
      }
      const twinDisk = join(DOCS_DIST, app.relTwin);
      if (!existsSync(twinDisk)) {
        fail(`docs-site/dist/${app.relTwin}: required agent-app Markdown twin missing`);
      }
    }
  }
}

for (const file of ["_pages.json", "favicon.svg", "site.webmanifest", "share.png", "chrome/webmcp.js"]) {
  if (!existsSync(join(DIST, file))) fail(`${file} missing`);
}

// IndexNow root verification key file (website-spec §6.3): exactly one 32-hex `.txt` file at the
// site root whose UTF-8 body equals its filename stem with no extra whitespace.
{
  const indexNowFiles = readdirSync(DIST).filter((name) => /^[0-9a-f]{32}\.txt$/.test(name));
  if (indexNowFiles.length !== 1) {
    fail(`IndexNow key file: expected 1 root <32-hex>.txt file in dist/, found ${indexNowFiles.length}`);
  } else {
    const fileName = indexNowFiles[0]!;
    const expectedKey = fileName.slice(0, -4);
    const actualKey = read(fileName);
    if (actualKey !== expectedKey) {
      fail(`IndexNow key file ${fileName}: content mismatch (must equal exact 32-hex key with no trailing whitespace)`);
    }
  }
}

// The poster, native sources and JSON-LD all come from one render. Check
// the version against bytes in dist, including the no-JavaScript page.
{
  const html = read("index.html");
  const pillars = Object.values(pillarFilms);
  const films = new Set(
    [movie.mp4, movie.webm, bikeFilm.mp4, bikeFilm.webm, walkthrough.wide.mp4, walkthrough.tall.mp4, ...pillars.map((film) => film.mp4)].filter(Boolean).map((asset) => asset.split("?")[0]),
  );
  for (const name of readdirSync(DIST)) {
    if (/\.(mp4|webm)$/i.test(name) && !films.has("/" + name)) {
      fail("Unused video " + name + " in the site bundle. Keep comparison cuts outside website/public/.");
    }
  }
  for (const asset of [movie.poster, movie.mp4, movie.webm, bikeFilm.poster, bikeFilm.mp4, bikeFilm.webm]) {
    if (!asset) continue;
    const [name, version] = asset.split("?v=");
    if (!name || !existsSync(join(DIST, name))) {
      fail("Missing home page film asset " + asset);
      continue;
    }
    const hash = createHash("sha256").update(readFileSync(join(DIST, name))).digest("hex").slice(0, 12);
    if (version !== hash) fail("Stale home page film version " + name);
    // Only the film under the prompt has a poster of its own. The other one's is a picture under it.
    const attribute = asset === movie.poster ? "poster" : "src";
    if (!html.includes(attribute + '="' + asset + '"')) fail("Missing home page film source " + asset);
  }
  // The pillar films: present, versioned by their bytes, and drawn on the page.
  for (const film of pillars) {
    for (const asset of [film.mp4, film.poster]) {
      const [name, version] = asset.split("?v=");
      if (!name || !existsSync(join(DIST, name))) {
        fail("Missing pillar film asset " + asset);
        continue;
      }
      const hash = createHash("sha256").update(readFileSync(join(DIST, name))).digest("hex").slice(0, 12);
      if (version !== hash) fail("Stale pillar film version " + name);
      if (statSync(join(DIST, name)).size > 3_500_000) fail("Pillar film asset over 3.5 MB: " + name);
      const attribute = asset === film.poster ? "poster" : "src";
      if (!html.includes(attribute + '="' + asset + '"')) fail("Missing pillar film source " + asset);
    }
  }
  const json = html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/)?.[1];
  const graph = json ? JSON.parse(json)["@graph"] : [];
  const film = graph.find((item: Record<string, unknown>) => item["@type"] === "VideoObject");
  if (film?.thumbnailUrl !== SITE_ORIGIN + movie.poster || film?.contentUrl !== SITE_ORIGIN + movie.mp4 ||
      film?.duration !== "PT" + movie.seconds + "S") fail("Home VideoObject differs from the hero");

  // The Paid inbox page's film: both cuts and both posters, and nothing of it loads before the visitor presses play.
  const page = read("paid-inbox/index.html");
  const { wide, tall } = walkthrough;
  for (const [asset, attribute] of [[wide.poster, "src"], [tall.poster, "srcSet"], [wide.mp4, "src"], [tall.mp4, "src"]] as const) {
    const [name, version] = asset.split("?v=");
    if (!name || !existsSync(join(DIST, name))) {
      fail("Missing Paid inbox film asset " + asset);
      continue;
    }
    const hash = createHash("sha256").update(readFileSync(join(DIST, name))).digest("hex").slice(0, 12);
    if (version !== hash) fail("Stale Paid inbox film version " + name);
    if (!page.toLowerCase().includes(attribute.toLowerCase() + '="' + asset.toLowerCase() + '"')) fail("Missing Paid inbox film source " + asset);
  }
  const player = page.match(/<video[^>]*>/g) ?? [];
  if (player.length !== 1 || !player[0]!.includes('preload="none"') || /autoplay|poster=/i.test(player[0]!)) {
    fail("The Paid inbox film must wait for a click: one <video> with preload none, no autoplay and no poster of its own");
  }
}

// No address outside the two origins is fetched by any page: no third-party
// script, style, font or image.
const ALLOWED = [SITE_ORIGIN];
function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? walk(path) : [path];
  });
}
for (const path of walk(DIST)) {
  if (!DEPLOY_BUILD && /\.(html|css|js|md|txt|xml|json|webmanifest)$/.test(path) && !path.includes("/.vite/")) {
    let text = readFileSync(path, "utf8");
    for (const allowed of ALLOWED_PRODUCTION_MENTIONS) text = text.replaceAll(allowed, "");
    if (text.includes(PRODUCTION_DOMAIN)) {
      fail(`${path.slice(DIST.length)}: a local build names ${PRODUCTION_DOMAIN}; local should be local`);
    }
  }
  if (!/\.(html|css)$/.test(path)) continue;
  const text = readFileSync(path, "utf8");
  for (const match of text.matchAll(/(?:src|href)="(https?:\/\/[^"]+)"|url\((https?:\/\/[^)]+)\)/g)) {
    const url = match[1] ?? match[2] ?? "";
    const isLink = match[0].startsWith("href");
    if (!ALLOWED.some((origin) => url.startsWith(origin)) && !isLink) {
      fail(`${path.slice(DIST.length)}: loads ${url} from another site`);
    }
  }
  if (/\.(html)$/.test(path) && /<link[^>]+rel="stylesheet"[^>]+href="https?:/.test(text)) {
    fail(`${path.slice(DIST.length)}: stylesheet from another site`);
  }
}

// The agent catalog: valid JSON, both names the same, naming both servers.
{
  const ard = read(".well-known/ard.json");
  if (ard !== read(".well-known/ai-catalog.json")) fail(".well-known/ard.json and ai-catalog.json differ");
  const catalog = JSON.parse(ard) as { specVersion?: string; entries?: { url?: string; representativeQueries?: string[] }[] };
  if (catalog.specVersion !== "1.0") fail(`ard.json: specVersion is ${catalog.specVersion ?? "missing"} (expected "1.0")`);
  for (const entry of catalog.entries ?? []) {
    const queries = entry.representativeQueries?.length ?? 0;
    if (queries < 2 || queries > 5) fail(`ard.json: ${entry.url} has ${queries} representativeQueries (2–5)`);
  }
  if ((catalog.entries ?? []).length !== 2) fail("ard.json: expected the board's and the docs' MCP servers");
}

// Agent Plugins 1.0.0 manifests: built origin-aware copies in dist/, and exact
// production-origin copies plus synced skills/hgy/SKILL.md at the open/ repo root.
{
  const plugin = JSON.parse(read("plugin.json")) as { $schema?: string; name?: string; repository?: string };
  if (plugin.$schema !== PLUGIN_SCHEMA) fail(`plugin.json: $schema is ${plugin.$schema ?? "missing"}`);
  if (plugin.name !== "hyperground") fail(`plugin.json: name is ${plugin.name ?? "missing"}`);
  const mcp = JSON.parse(read("mcp.json")) as {
    $schema?: string;
    mcpServers?: Record<string, { type?: string; url?: string }>;
  };
  if (mcp.$schema !== MCP_SCHEMA) fail(`mcp.json: $schema is ${mcp.$schema ?? "missing"}`);
  if (
    mcp.mcpServers?.hyperground?.type !== "streamable-http" ||
    mcp.mcpServers.hyperground.url !== `${SITE_ORIGIN}/mcp` ||
    !isValidAgentPluginMcpUrl(mcp.mcpServers.hyperground.url)
  ) {
    fail(
      `mcp.json: missing, mismatched, or non-§7.2.1 hyperground streamable-http server URL (${mcp.mcpServers?.hyperground?.url ?? "missing"}; use http://localhost, http://127.0.0.1, or https://)`,
    );
  }
  if (
    mcp.mcpServers?.["hyperground-docs"]?.type !== "streamable-http" ||
    mcp.mcpServers["hyperground-docs"].url !== `${DOCS_URL}/mcp` ||
    !isValidAgentPluginMcpUrl(mcp.mcpServers["hyperground-docs"].url)
  ) {
    fail(
      `mcp.json: missing, mismatched, or non-§7.2.1 hyperground-docs streamable-http server URL (${mcp.mcpServers?.["hyperground-docs"]?.url ?? "missing"}; use http://localhost, http://127.0.0.1, or https://)`,
    );
  }
  const repoRoot = (rel: string) => fileURLToPath(new URL(`../../${rel}`, import.meta.url));
  const prodOrigins = { site: `https://${PRODUCTION_DOMAIN}`, docs: `https://${PRODUCTION_DOMAIN}/docs` };
  if (readFileSync(repoRoot("plugin.json"), "utf8") !== `${JSON.stringify(agentPluginManifest(prodOrigins), null, 2)}\n`) {
    fail("open/plugin.json differs from agentPluginManifest(production)");
  }
  if (readFileSync(repoRoot("mcp.json"), "utf8") !== `${JSON.stringify(agentPluginMcp(prodOrigins), null, 2)}\n`) {
    fail("open/mcp.json differs from agentPluginMcp(production)");
  }
  if (readFileSync(repoRoot("skills/hgy/SKILL.md"), "utf8") !== readFileSync(repoRoot("SKILL.md"), "utf8")) {
    fail("open/skills/hgy/SKILL.md differs from open/SKILL.md");
  }
  // §7.2.1 validator unit controls (userinfo, fragments including empty `#`, `*.localhost`, valid origins).
  const mustAccept = [
    "https://hyperground.net/mcp",
    "https://hyperground.net/docs/mcp",
    "http://localhost:18480/mcp",
    "http://127.0.0.1:18480/mcp",
    "http://[::1]:18480/mcp",
  ];
  for (const url of mustAccept) {
    if (!isValidAgentPluginMcpUrl(url)) {
      fail(`isValidAgentPluginMcpUrl rejected valid §7.2.1 URL: ${url}`);
    }
  }
  const mustReject = [
    "http://app.localhost:18480/mcp",
    "http://hyperground.net/mcp",
    "https://user:pass@hyperground.net/mcp",
    "https://user@hyperground.net/mcp",
    "https://@hyperground.net/mcp",
    "http://user@127.0.0.1:18480/mcp",
    "http://@localhost:18480/mcp",
    "https://hyperground.net/mcp#section",
    "https://hyperground.net/mcp#",
    "http://127.0.0.1:18480/mcp#section",
    "http://localhost:18480/mcp#",
  ];
  for (const url of mustReject) {
    if (isValidAgentPluginMcpUrl(url)) {
      fail(`isValidAgentPluginMcpUrl accepted invalid §7.2.1 URL: ${url}`);
    }
  }
}
for (const file of PUBLIC_PAGES.map((page) => page.htmlFile)) {
  if (!read(file).includes('<link rel="ard" href="/.well-known/ard.json" />')) fail(`${file}: no <link rel="ard">`);
}
{
  const notFound = read("404.html");
  if (notFound.includes(PUBLIC_PAGES[0]!.description)) fail("404.html: still carries the home page's description");
  if (notFound.includes('rel="ard"')) fail("404.html: carries <link rel=\"ard\">");
  if (notFound.includes("/chrome/webmcp.js")) fail("404.html: must not load /chrome/webmcp.js");
}

// THE PAYMENT NETWORK (website-spec §9): the manifest names the network the
// pages were built for, and the pages say only what is true of it. A Base
// build names no test money; a Base Sepolia build names no real USDC.
{
  const manifest = JSON.parse(read("_pages.json")) as { x402Network?: string };
  if (manifest.x402Network !== X402_NETWORK.caip2) {
    fail(`_pages.json: x402Network is ${manifest.x402Network ?? "missing"}, expected ${X402_NETWORK.caip2}`);
  }
  const WRONG = X402_NETWORK.testnet ? /real USDC|are final/i : /test money|testnet|Base Sepolia|no real money/i;
  for (const path of walk(DIST)) {
    if (!/\.(html|md|txt)$/.test(path) || path.includes("/.vite/")) continue;
    const said = readFileSync(path, "utf8").match(WRONG);
    if (said) fail(`${path.slice(DIST.length)}: says "${said[0]}" on a ${X402_NETWORK.name} build`);
  }
}

// Store plugin packages (design doc 23 §3-§4): A1 YAML frontmatter,
// A2 plugin-steps-match-pages drift check, A3 OpenAI handoff boundary,
// A4 URL host allowlist, A5 vendored Agent Plugins 1.0.0 schema + OpenAI paths,
// A6 closed allowlist + length/word/no-price-word limits, A7 determinism +
// SHA256SUMS + tag version ratchet.
verifyStorePlugins(fail);

if (problems.length > 0) {
  console.error(`check-the-build: ${problems.length} problem(s)\n- ${problems.join("\n- ")}`);
  process.exit(1);
}
console.log(`check-the-build: ${PUBLIC_PAGES.length} public pages, 404, sitemap, llms.txt and manifests OK (${X402_NETWORK.name}, ${X402_NETWORK.caip2})`);
