// EVERY PAGE AS HTML, drawn at build time by the same components the
// browser runs: `vite build --ssr` bundles this file, and
// `tools/write-the-public-pages.ts` puts what it draws into `dist/`.
// Passing the page through `<App at drawn />` keeps the tree the browser
// hydrates.

import { StrictMode, type ReactNode } from "react";
import { renderToString } from "react-dom/server";
import { App } from "./app.tsx";
import { HomePage } from "./home.tsx";
import { NotFoundPage } from "./not-found.tsx";
import { OpenSourcePage } from "./open-source.tsx";
import { ContactPage } from "./contact.tsx";
import { PaidMessagesPage } from "./paid-messages.tsx";
import { PrivacyPage } from "./privacy.tsx";
import { TermsPage } from "./terms.tsx";
import type { PublicPagePath } from "./public-pages.ts";

export { llmsTxt, markdownFor } from "./markdown-renditions.ts";
export { jsonInHtml, structuredDataFor } from "./structured-data.ts";
export { THEME_FIRST } from "@/chrome/draw-the-chrome.ts";
export { givePackages } from "./open-source.tsx";
export { agentCatalog } from "./agent-catalog.ts";
export { agentPluginManifest, agentPluginMcp } from "./agent-plugin.ts";
export { ORIGINS } from "./site.tsx";

function pageNode(path: PublicPagePath): ReactNode {
  switch (path) {
    case "/":
      return <HomePage />;
    case "/paid-messages/":
      return <PaidMessagesPage />;
    case "/privacy/":
      return <PrivacyPage />;
    case "/terms/":
      return <TermsPage />;
    case "/open-source/":
      return <OpenSourcePage />;
    case "/contact/":
      return <ContactPage />;
    default:
      return path satisfies never;
  }
}

export function renderPage(path: PublicPagePath): string {
  return renderToString(
    <StrictMode>
      <App at={path} drawn={pageNode(path)} />
    </StrictMode>,
  );
}

export function renderNotFoundPage(): string {
  return renderToString(
    <StrictMode>
      <App at="/404" drawn={<NotFoundPage />} />
    </StrictMode>,
  );
}
