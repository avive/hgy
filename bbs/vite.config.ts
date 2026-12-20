import { defineConfig, type Plugin } from "vite";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import {
  ICON_TAGS,
  THEME_FIRST,
  drawPublicHeadTags,
  drawTheHeader,
  type SiteNav,
} from "../design-system/chrome/draw-the-chrome.ts";
import { DOCS_URL, LOCAL_SITE_ORIGIN, SITE_ORIGIN } from "./src/origins.ts";
import { PAGE } from "./src/page.ts";

// THE hg BBS (design doc 22 §9): a standalone React app at `/bbs/`, built
// into the one site bundle beside the website and the docs. `@/` points at
// the design system, as the website's does, for the retro renderer
// (`@/retro/`) and the shared helpers.
//
// It wears the website's own chrome, drawn here by the shared renderer
// (`draw-the-chrome.ts`) exactly as `open/website/src/site.tsx` draws it:
// the header, with no menu button, from `site-nav.json` and the build's two
// origins. The BBS draws no site footer (founder, 20 December 16:37: "We
// can have no footer in the BBS page"): the page is exactly the window, the
// header and the monitor, and never scrolls. The step runs after Vite has
// written its own tags (`order: "post"`), so `base: "/bbs/"` never rewrites
// the chrome's root paths, `/chrome/chrome.css` and `/chrome/chrome.js`,
// which the website's build puts at the root. Its only inline script is the
// shared theme script, `THEME_FIRST`, whose CSP hash the website already
// lists.

const CHROME_DIR = new URL("../design-system/chrome/", import.meta.url);
const NAV = JSON.parse(readFileSync(new URL("site-nav.json", CHROME_DIR), "utf8")) as SiteNav;
const ORIGINS = { site: SITE_ORIGIN, docs: DOCS_URL };

function escapeHtml(text: string): string {
  return text.replaceAll("&", "&amp;").replaceAll('"', "&quot;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}

/** Replaces the one match of `pattern`, or stops the build. */
function replaceTheOne(html: string, pattern: RegExp, by: string, what: string): string {
  const found = html.match(new RegExp(pattern.source, "g"))?.length ?? 0;
  if (found !== 1) throw new Error(`the-shared-chrome: index.html holds ${found} ${what}, and the page is drawn only over exactly one`);
  return html.replace(pattern, () => by);
}

const HEAD = [
  `<title>${escapeHtml(PAGE.title)}</title>`,
  `<meta name="description" content="${escapeHtml(PAGE.description)}" />`,
  `<link rel="canonical" href="${escapeHtml(`${SITE_ORIGIN}${PAGE.path}`)}" />`,
  '<meta property="og:type" content="website" />',
  '<meta property="og:site_name" content="Hyperground" />',
  '<meta property="og:locale" content="en_US" />',
  `<meta property="og:title" content="${escapeHtml(PAGE.title)}" />`,
  `<meta property="og:description" content="${escapeHtml(PAGE.description)}" />`,
  `<meta property="og:url" content="${escapeHtml(`${SITE_ORIGIN}${PAGE.path}`)}" />`,
  '<meta name="twitter:card" content="summary_large_image" />',
  drawPublicHeadTags(ORIGINS, { title: PAGE.title, description: PAGE.description }),
  ICON_TAGS,
  '<link rel="stylesheet" href="/chrome/chrome.css" />',
  '<script src="/chrome/chrome.js" defer></script>',
].join("\n    ");

/** The chrome step over `index.html`, which `node --test` runs too: the
 *  theme script first after the charset, as the website's pages carry it
 *  (`tools/write-the-public-pages.ts`), the head tags, and the shared header;
 *  no site footer. */
export function drawThePage(html: string): string {
  let page = replaceTheOne(html, /<meta charset="utf-8" \/>/, `<meta charset="utf-8" />\n    <script>${THEME_FIRST}</script>`, "charsets");
  page = replaceTheOne(page, /<!--hg-head-->/, HEAD, "head markers");
  return replaceTheOne(page, /<!--hg-header-->/, drawTheHeader(NAV, ORIGINS, "site", { menu: "none" }), "header markers");
}

function theSharedChrome(): Plugin {
  return {
    name: "the-shared-chrome",
    transformIndexHtml: {
      order: "post",
      handler: drawThePage,
    },
    // Locally, the dev server serves the shared chrome from the design
    // system, as the website's does; a build links the website's copies.
    configureServer(server) {
      const types: Record<string, string> = {
        "chrome.css": "text/css; charset=utf-8",
        "chrome.js": "text/javascript; charset=utf-8",
        "hyperground.svg": "image/svg+xml",
        "hyperground-light.svg": "image/svg+xml",
        "manrope-latin-800-normal.woff2": "font/woff2",
      };
      server.middlewares.use("/chrome", (request, response, next) => {
        const name = (request.url ?? "/").slice(1).split("?")[0] ?? "";
        const type = types[name];
        if (!type) {
          next();
          return;
        }
        response.setHeader("content-type", type);
        response.end(readFileSync(new URL(name, CHROME_DIR)));
      });
    },
  };
}

const designSystem = fileURLToPath(new URL("../design-system", import.meta.url));

export default defineConfig({
  base: "/bbs/",
  plugins: [react(), theSharedChrome()],
  define: {
    // The two origins, the same in every bundle (`src/origins.ts`).
    "process.env.BBA_API_ORIGIN": JSON.stringify(SITE_ORIGIN),
    "process.env.BBA_DOCS_URL": JSON.stringify(DOCS_URL),
  },
  resolve: {
    alias: { "@": designSystem },
    // The design system's files live outside this package; anything they
    // import resolves from here.
    dedupe: ["react", "react-dom"],
  },
  server: {
    port: 5176,
    // The API on the standing local deploy, so the dev server reads it at its
    // own origin, as the page will in production.
    proxy: { "/v1": LOCAL_SITE_ORIGIN },
    fs: { allow: [fileURLToPath(new URL("..", import.meta.url))] },
  },
  preview: {
    port: 4175,
    strictPort: true,
    host: "127.0.0.1",
    proxy: { "/v1": LOCAL_SITE_ORIGIN },
  },
  build: {
    outDir: "dist",
    assetsDir: "assets",
    sourcemap: false,
    target: ["chrome111", "edge111", "firefox113", "safari16.4"],
  },
});
