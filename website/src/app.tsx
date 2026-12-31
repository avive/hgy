// WHICH PAGE AN ADDRESS DRAWS. Every page arrives pre-rendered
// (`tools/write-the-public-pages.ts`); the browser hydrates the same tree.
// The home page is in the main bundle; every other page is a script of its
// own, loaded before hydration by `preloadPage` (its `modulepreload` is in
// the page's head), so React takes over without redrawing.

import { lazy, Suspense, type ComponentType, type ReactNode } from "react";
import { HomePage } from "./home.tsx";

export type Page = "home" | "paid-messages" | "privacy" | "terms" | "open-source" | "contact" | "not-found";

function at(path: string, page: string): boolean {
  return path === page || path === `${page}/` || path === `${page}/index.html`;
}

export function whichPage(path: string): Page {
  if (path === "/" || path === "/index.html") return "home";
  if (at(path, "/paid-messages")) return "paid-messages";
  if (at(path, "/privacy")) return "privacy";
  if (at(path, "/terms")) return "terms";
  if (at(path, "/open-source")) return "open-source";
  if (at(path, "/contact")) return "contact";
  return "not-found";
}

const LOADERS: Record<Exclude<Page, "home">, () => Promise<ComponentType>> = {
  "paid-messages": () => import("./paid-messages.tsx").then((page) => page.PaidMessagesPage),
  privacy: () => import("./privacy.tsx").then((page) => page.PrivacyPage),
  terms: () => import("./terms.tsx").then((page) => page.TermsPage),
  "open-source": () => import("./open-source.tsx").then((page) => page.OpenSourcePage),
  contact: () => import("./contact.tsx").then((page) => page.ContactPage),
  "not-found": () => import("./not-found.tsx").then((page) => page.NotFoundPage),
};

const resolved: Partial<Record<Page, ComponentType>> = {};

/** Loads the page's own script before hydration; null for the home page. */
export function preloadPage(path: string): Promise<void> | null {
  const page = whichPage(path);
  if (page === "home" || resolved[page]) return null;
  return LOADERS[page]().then((Component) => {
    resolved[page] = Component;
  });
}

const LAZY: Record<Exclude<Page, "home">, ComponentType> = {
  "paid-messages": lazy(() => LOADERS["paid-messages"]().then((Component) => ({ default: Component }))),
  privacy: lazy(() => LOADERS.privacy().then((Component) => ({ default: Component }))),
  terms: lazy(() => LOADERS.terms().then((Component) => ({ default: Component }))),
  "open-source": lazy(() => LOADERS["open-source"]().then((Component) => ({ default: Component }))),
  contact: lazy(() => LOADERS.contact().then((Component) => ({ default: Component }))),
  "not-found": lazy(() => LOADERS["not-found"]().then((Component) => ({ default: Component }))),
};

/** The app at `at`. `drawn` is the page the build draws synchronously, so
 *  the pre-rendered tree is the one the browser hydrates. */
export function App({ at: path, drawn }: { at: string; drawn?: ReactNode }) {
  const page = whichPage(path);
  if (drawn) return <>{drawn}</>;
  if (page === "home") return <HomePage />;
  const Ready = resolved[page];
  if (Ready) return <Ready />;
  const Lazy = LAZY[page];
  return (
    <Suspense fallback={null}>
      <Lazy />
    </Suspense>
  );
}
