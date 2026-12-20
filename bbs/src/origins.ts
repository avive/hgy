// WHERE THE SITE AND THE DOCS LIVE, read at build time as the website reads
// them (`open/website/src/origins.ts`): `BBA_API_ORIGIN`, the site's origin
// (the API's too), and `BBA_DOCS_URL`, the docs' base URL. Unset, a build is
// a local one, for the standing local deploy.
//
// The build tools read `process.env` directly. In the browser bundle,
// `vite.config.ts` replaces each `process.env.*` expression below with the
// value it read.

function strip(origin: string): string {
  return origin.trim().replace(/\/+$/, "");
}

/** The standing local deploy, which serves the site, the docs and the API. */
export const LOCAL_SITE_ORIGIN = "http://127.0.0.1:18480";
export const LOCAL_DOCS_URL = `${LOCAL_SITE_ORIGIN}/docs`;

export const SITE_ORIGIN: string = strip(process.env.BBA_API_ORIGIN || LOCAL_SITE_ORIGIN);
export const DOCS_URL: string = strip(process.env.BBA_DOCS_URL || LOCAL_DOCS_URL);

/** The site's address as the home page writes it in words. */
export const SITE_HOST: string = SITE_ORIGIN.replace(/^https?:\/\//, "");
