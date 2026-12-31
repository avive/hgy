// THE SITE'S CHROME: the header and the footer every page stands between,
// drawn from the one menu in `@/chrome/site-nav.json`. The header is the
// shared chrome's, the same on every Hyperground page, so the website and
// the docs read as one site (docs/website-spec.md §5).

import type { ReactNode } from "react";
import {
  addressOf as addressOnHost,
  drawTheFooter,
  drawTheHeader,
  type MenuButton,
  type SiteNav,
} from "@/chrome/draw-the-chrome.ts";
import NAV_FILE from "@/chrome/site-nav.json";
import { DOCS_URL, SITE_ORIGIN } from "./origins.ts";

export const NAV: SiteNav = NAV_FILE;

/** The two origins this build names, as the shared chrome takes them. */
export const ORIGINS = { site: SITE_ORIGIN, docs: DOCS_URL };

/** A menu address as this site links it: a path for its own pages, a full
 *  address for the docs. */
export function addressOf(href: string): string {
  return addressOnHost(href, ORIGINS, "site");
}

/** THE HEADER: the shared chrome's, the same markup the docs, the explainer
 *  and the game page wear (`draw-the-chrome.ts`). Its switch and menu
 *  button work through `/chrome/chrome.js`. The wrapper takes no box, so
 *  the header stays sticky over the whole page. */
export function SiteHeader({ menu = "none", current }: { menu?: MenuButton; current?: string }) {
  return (
    <div
      className="contents"
      dangerouslySetInnerHTML={{ __html: drawTheHeader(NAV, ORIGINS, "site", { menu, current }) }}
    />
  );
}

/** THE FOOTER: the shared chrome's, the same on every Hyperground page
 *  (`draw-the-chrome.ts`). */
export function SiteFooter() {
  return <div className="contents" dangerouslySetInnerHTML={{ __html: drawTheFooter(NAV, ORIGINS, "site") }} />;
}

/** A page between the header and the footer. A page with contents down
 *  the left gets the header's menu button, which opens them on a phone.
 *  `current` is the `href` of the page's own entry in the menu, if it has one. */
export function SitePage({
  children,
  contents = false,
  current,
}: {
  children: ReactNode;
  contents?: boolean;
  current?: string;
}) {
  return (
    <div className="flex min-h-dvh flex-col">
      <SiteHeader menu={contents ? "ours" : "none"} current={current} />
      <main id="main" className="flex flex-1 flex-col">
        {children}
      </main>
      <SiteFooter />
    </div>
  );
}

/** For a page that names the site's own address in words. */
export const SITE_HOST = SITE_ORIGIN.replace(/^https?:\/\//, "");
