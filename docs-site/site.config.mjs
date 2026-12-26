// Single source of build-time configuration for the hg docs site.
// Spec: docs/agent-docs-site-spec.md (§2 placeholders, §3.1 URL rules, §6.2 sections).

import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const strip = (url) => url.replace(/\/+$/, '');

/**
 * The docs base URL a build gets when no docs setting is given: the standing local deploy's, so a
 * local build links only local addresses (founder, 13 December: "local should be local").
 */
export const PLACEHOLDER_DOCS_ORIGIN = 'http://127.0.0.1:18480/docs';

/**
 * The docs base URL (spec §2.0): the site origin plus `/docs` since the docs moved under the apex
 * (founder, 13 December). BBA_DOCS_URL sets it. The name DOCS_ORIGIN is kept for this value
 * throughout the build.
 */
const DOCS_ENV = (process.env.BBA_DOCS_URL || '').trim();
export const DOCS_ORIGIN = strip(DOCS_ENV || PLACEHOLDER_DOCS_ORIGIN);

/** The path the docs are served under: `/docs`, or `` for a build at an origin's root. */
export const DOCS_BASE = strip(new URL(DOCS_ORIGIN).pathname);

/** A docs page path (`/guides/boards/`) as a URL path under the base (`/docs/guides/boards/`). */
export const withBase = (path) => `${DOCS_BASE}${path}`;

/** True for a build with no docs setting at all, which is never deployed (private pages need it). */
export const IS_LOCAL_BUILD = !DOCS_ENV;

/**
 * Standalone explainer pages for people, served as they are from public/ (spec §6.8). Each keeps
 * its own design and has no Markdown twin, so they stay out of nav.json, llms.txt and the docs MCP;
 * the sidebar links them in their own group.
 */
export const EXPLAINERS = [
	{ label: 'What hg is, in plain language', path: '/explainer/' },
	{ label: "Atoshi's Treasure: the launch game", path: '/game/' },
];

/** Every private page is served under this path, and only from a local build. */
export const PRIVATE_PREFIX = '/private/';

/**
 * The manifest of private pages kept outside open/. By default it is docs-private.json in the
 * private repo that holds open/ as a submodule; BBA_DOCS_PRIVATE_MANIFEST names another file.
 * Astro bundles this module into dist/.prerender/ chunks where import.meta.url no longer points
 * here, so fall back to process.cwd() (matching GENERATED_DIR below).
 */
export const PRIVATE_MANIFEST =
	process.env.BBA_DOCS_PRIVATE_MANIFEST ||
	[fileURLToPath(new URL('../../docs-private.json', import.meta.url)), resolve(process.cwd(), '../../docs-private.json')].find((p) =>
		existsSync(p),
	) ||
	fileURLToPath(new URL('../../docs-private.json', import.meta.url));

/**
 * The private pages this build adds (spec §6.8): `{ label, path, source }` with an absolute source.
 * Empty unless the build is local, the manifest exists, and BBA_DOCS_PRIVATE is not "0".
 * Throws on a malformed manifest so a typo can't publish a page at an unexpected path.
 */
export function privatePages() {
	if (!PRIVATE_PAGES_ALLOWED() || process.env.BBA_DOCS_PRIVATE === '0' || !existsSync(PRIVATE_MANIFEST)) return [];
	const manifest = JSON.parse(readFileSync(PRIVATE_MANIFEST, 'utf8'));
	const baseDir = dirname(PRIVATE_MANIFEST);
	return (manifest.pages ?? []).map((page) => {
		const pathOk = /^\/private\/([a-z0-9-]+\/)+$/.test(page.path ?? '');
		if (!pathOk || !page.label || !page.source) {
			throw new Error(`${PRIVATE_MANIFEST}: each page needs a label, a source and a path under ${PRIVATE_PREFIX} (got ${JSON.stringify(page)})`);
		}
		const source = resolve(baseDir, page.source);
		if (!existsSync(source)) throw new Error(`${PRIVATE_MANIFEST}: missing source ${source}`);
		return { label: page.label, path: page.path, source };
	});
}

/** Public API origin used in examples. Placeholder until the production domain is chosen. */
export const API_ORIGIN = strip(process.env.BBA_API_ORIGIN || 'http://127.0.0.1:18480');

/**
 * A build whose two origins are plain-http loopback hosts: the standing local deploy (`bba-eval
 * local-deploy`, http://127.0.0.1:18480 and http://docs.localhost:18480), which a local build with
 * no env vars also defaults to, so every link resolves on the founder's machine ("local should be
 * local"). Such a build is never deployed, so check.mjs doesn't ask it for real https origins.
 */
// Path segments may hold dots: a release's frozen docs live at /docs/releases/0.1.6 (spec §10.6).
const LOOPBACK_ORIGIN = /^http:\/\/(127\.0\.0\.1|localhost|\[::1\]|[a-z0-9-]+\.localhost)(:\d+)?(\/[a-z0-9.-]+)*$/;
export const IS_LOOPBACK_BUILD = LOOPBACK_ORIGIN.test(DOCS_ORIGIN) && LOOPBACK_ORIGIN.test(API_ORIGIN);

/**
 * The payment network the deployment settles on: `BBA_X402_NETWORK`, the server's own setting, so
 * one deployment environment gives the server and its pages the same network: Base (`eip155:8453`)
 * or Base Sepolia (`eip155:84532`). Any other value fails the build, so no page guesses whether the
 * money is real. Unset, the default follows the build (founder, 14 December: testnet for local and
 * test builds, mainnet for production): a build whose API origin is loopback is for Base Sepolia, and
 * a deploy build is for Base. A test deployment sets eip155:84532. The website reads it the same
 * way (src/network.ts).
 */
// Each network's name and the server's defaults for it: the USDC contract and its EIP-712 name
// (crates/bba-server/src/payments/types.rs), so a docs example never pairs one network with
// another's token, which the server refuses.
const X402_NETWORKS = {
	'eip155:8453': { name: 'Base', usdc: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', tokenName: 'USD Coin' },
	'eip155:84532': { name: 'Base Sepolia', usdc: '0x036CbD53842c5426634e7929541eC2318f3dCF7e', tokenName: 'USDC' },
};
const DEFAULT_X402_NETWORK = LOOPBACK_ORIGIN.test(API_ORIGIN) ? 'eip155:84532' : 'eip155:8453';
export const X402_NETWORK = (process.env.BBA_X402_NETWORK ?? '').trim().toLowerCase() || DEFAULT_X402_NETWORK;
if (!Object.hasOwn(X402_NETWORKS, X402_NETWORK)) {
	throw new Error(`BBA_X402_NETWORK=${process.env.BBA_X402_NETWORK}: the docs know only eip155:8453 (Base) and eip155:84532 (Base Sepolia)`);
}
export const X402_NETWORK_NAME = X402_NETWORKS[X402_NETWORK].name;

/**
 * Facts the generated catalogs hold (bba-docgen: generated/versions.json and openapi.json), so prose
 * never hardcodes a version or a count that drifts: the CLI and MCP server versions, and how many
 * signed operations accept envelope protocol 1, 2 or both (`x-bba-envelope-protocol-versions`).
 */
// Astro bundles this file into dist/ chunks, where import.meta.url no longer points here; the build
// runs in docs-site/, so the working directory is the fallback.
const GENERATED_DIR = [fileURLToPath(new URL('./generated/', import.meta.url)), resolve(process.cwd(), 'generated')].find((dir) =>
	existsSync(resolve(dir, 'versions.json')),
);
if (!GENERATED_DIR) throw new Error('site.config.mjs: generated/versions.json not found (run from open/docs-site)');
const GENERATED_JSON = (name) => JSON.parse(readFileSync(resolve(GENERATED_DIR, name), 'utf8'));
const VERSIONS_JSON = GENERATED_JSON('versions.json');
const ENVELOPE_COUNTS = { v1: 0, v2: 0, both: 0 };
for (const item of Object.values(GENERATED_JSON('openapi.json').paths)) {
	for (const op of Object.values(item)) {
		const versions = (op && op['x-bba-envelope-protocol-versions']) || [];
		if (versions.length === 0) continue;
		const key = versions.includes(1) && versions.includes(2) ? 'both' : versions.includes(2) ? 'v2' : 'v1';
		ENVELOPE_COUNTS[key] += 1;
	}
}
if (ENVELOPE_COUNTS.v2 + ENVELOPE_COUNTS.both !== VERSIONS_JSON.api.envelope_protocol_versions.v2_accepted_on.length) {
	throw new Error('site.config.mjs: openapi.json and versions.json disagree on the operations that accept protocol 2');
}

/*
 * Versions (spec §10). Every page names the release it covers: the pill in the header and, in every
 * twin and llms.txt, a "Covers" line under the index directive. The values come from
 * generated/versions.json only. A release is named by its server version; releases.json is the
 * release history the release cut appends to (§10.8). The baseline is the first public release:
 * nothing earlier is named or archived.
 */
export { VERSIONS_JSON };
export const BASELINE = { release: '0.1.6', server: '0.1.6', hgy: '0.1.5' };
export const SERVER_VERSION = VERSIONS_JSON.api.server_version;
export const CLI_VERSION = VERSIONS_JSON.cli.latest;
/** True from release 0.1.7 on, when server, hgy and docs share one version number. */
export const ONE_VERSION = SERVER_VERSION === CLI_VERSION;
/**
 * How many releases the site keeps, the current one included: their frozen docs (§10.6) and their
 * changelog entries (§10.5). `release.sh rc` reads it to drop the oldest release's entries.
 */
export const DOCS_ARCHIVE_KEEP = 2;

/** Compare two `x.y.z` versions: negative, zero or positive. */
export function compareVersions(a, b) {
	const pa = String(a).split('.').map(Number);
	const pb = String(b).split('.').map(Number);
	for (let i = 0; i < 3; i += 1) {
		const d = (pa[i] ?? 0) - (pb[i] ?? 0);
		if (d !== 0) return d;
	}
	return 0;
}

/** The changelog anchor of a release: `## Release 0.1.6` → `release-016`. */
export const releaseAnchor = (release) => `release-${release.replace(/\./g, '')}`;

const RELEASES_FILE =
	(process.env.BBA_DOCS_RELEASES_JSON || '').trim() ||
	[fileURLToPath(new URL('./releases.json', import.meta.url)), resolve(process.cwd(), 'releases.json')].find((p) => existsSync(p));
if (!RELEASES_FILE || !existsSync(RELEASES_FILE)) throw new Error('site.config.mjs: releases.json not found (run from open/docs-site)');
/** Every published release, newest first: `{ release, date, server, hgy, tag }`. */
export const RELEASES = JSON.parse(readFileSync(RELEASES_FILE, 'utf8')).releases ?? [];
for (const [i, r] of RELEASES.entries()) {
	if (!/^\d+\.\d+\.\d+$/.test(r.release ?? '') || r.server !== r.release || !/^\d+\.\d+\.\d+$/.test(r.hgy ?? '') || !/^\d{4}-\d{2}-\d{2}$/.test(r.date ?? '')) {
		throw new Error(`${RELEASES_FILE}: malformed release ${JSON.stringify(r)}`);
	}
	if (compareVersions(r.release, BASELINE.server) < 0) throw new Error(`${RELEASES_FILE}: ${r.release} is older than the first public release ${BASELINE.server}`);
	if (compareVersions(r.release, '0.1.7') >= 0 && r.hgy !== r.release) {
		throw new Error(`${RELEASES_FILE}: release ${r.release} must use one version (hgy must equal ${r.release}, got ${r.hgy})`);
	}
	if (compareVersions(r.release, '0.1.7') >= 0 && r.tag !== `v${r.release}`) {
		throw new Error(`${RELEASES_FILE}: release ${r.release} must use tag v${r.release} (got ${r.tag})`);
	}
	if (i > 0 && compareVersions(RELEASES[i - 1].release, r.release) <= 0) throw new Error(`${RELEASES_FILE}: releases must be newest first`);
}
/** The releases whose frozen docs the bundle keeps under /releases/<x>/. */
export const ARCHIVED_RELEASES = RELEASES.slice(0, DOCS_ARCHIVE_KEEP);
/** The releases this build's own changelogs hold: the newest ones up to the release it covers. */
export const CHANGELOG_RELEASES = RELEASES.filter((r) => compareVersions(r.release, SERVER_VERSION) <= 0).slice(0, DOCS_ARCHIVE_KEEP);

/**
 * True for a link to the changelog entries of a release this build's changelogs no longer hold. A
 * "Changed in" line keeps its text for good and loses only this link.
 */
export function isDroppedChangelogLink(url) {
	const anchor = /^\/changelog\/(?:api|cli|mcp)\/#(release-\d+)$/.exec(url)?.[1];
	return Boolean(anchor) && RELEASES.some((r) => releaseAnchor(r.release) === anchor) && !CHANGELOG_RELEASES.some((r) => releaseAnchor(r.release) === anchor);
}
/** Markdown without its ` ([changelog](…))` links to dropped entries. The HTML drops them in remark-origins.mjs. */
export const withoutDroppedChangelogLinks = (markdown) =>
	markdown.replace(/ \(\[changelog\]\(([^)\s]+)\)\)/g, (whole, url) => (isDroppedChangelogLink(url) ? '' : whole));

/**
 * An archive build (§10.6): BBA_DOCS_RELEASE names the release this tree is, and BBA_DOCS_URL ends
 * in /releases/<x>. BBA_DOCS_CURRENT_RELEASE names the release served at the current docs, and
 * BBA_DOCS_CURRENT_PAGES a JSON list of the current docs' page paths, for the banner and canonical.
 */
export const ARCHIVE_RELEASE = (process.env.BBA_DOCS_RELEASE || '').trim() || null;
if (ARCHIVE_RELEASE) {
	if (!DOCS_ORIGIN.endsWith(`/releases/${ARCHIVE_RELEASE}`)) throw new Error(`site.config.mjs: an archive of ${ARCHIVE_RELEASE} must be built at .../releases/${ARCHIVE_RELEASE} (got ${DOCS_ORIGIN})`);
	if (ARCHIVE_RELEASE !== SERVER_VERSION) throw new Error(`site.config.mjs: BBA_DOCS_RELEASE=${ARCHIVE_RELEASE} but this tree's versions.json is server ${SERVER_VERSION}`);
}
/** The docs base URL of the current release (the archive's own base minus /releases/<x>). */
export const CURRENT_DOCS_ORIGIN = ARCHIVE_RELEASE ? DOCS_ORIGIN.slice(0, -`/releases/${ARCHIVE_RELEASE}`.length) : DOCS_ORIGIN;
/** The release entry this build covers, or null for a build that is not a published release. */
export const THIS_RELEASE = RELEASES.find((r) => r.release === SERVER_VERSION) ?? null;
if (ARCHIVE_RELEASE && !THIS_RELEASE) throw new Error(`site.config.mjs: release ${ARCHIVE_RELEASE} is not in releases.json`);
/** The release served at the current docs (null before the first public release). */
export const CURRENT_RELEASE = ARCHIVE_RELEASE ? (process.env.BBA_DOCS_CURRENT_RELEASE || '').trim() || ARCHIVE_RELEASE : (THIS_RELEASE?.release ?? null);
/** True on an archive of a release that is no longer the current one: its pages carry the banner. */
export const IS_OLDER_RELEASE = Boolean(ARCHIVE_RELEASE && CURRENT_RELEASE !== ARCHIVE_RELEASE);
const CURRENT_PAGES = (() => {
	const file = (process.env.BBA_DOCS_CURRENT_PAGES || '').trim();
	return file ? new Set(JSON.parse(readFileSync(file, 'utf8'))) : null;
})();
/** A page's address in the current docs, or the versions page when the current docs dropped it. */
export function currentUrlOf(pagePath) {
	if (!ARCHIVE_RELEASE || !CURRENT_PAGES || CURRENT_PAGES.has(pagePath)) return `${CURRENT_DOCS_ORIGIN}${pagePath}`;
	return `${CURRENT_DOCS_ORIGIN}/versions/`;
}

/** The release this build covers: `hg 0.1.7` from 0.1.7, and `API 0.1.6 · hgy 0.1.5` for 0.1.6 (founder, 16 December). */
export const PILL_TEXT = ONE_VERSION ? `hg ${SERVER_VERSION}` : `API ${SERVER_VERSION} · hgy ${CLI_VERSION}`;
/** The twin's and llms.txt's Covers line (§10.2), without the leading `> `. */
export function coversLine() {
	const release = THIS_RELEASE ? ` (release ${THIS_RELEASE.release}, ${THIS_RELEASE.date})` : '';
	return `Covers: ${PILL_TEXT}${release} · Versions: ${CURRENT_DOCS_ORIGIN}/versions/`;
}
/** The older-release banner (§10.6), without the leading `> `. */
export function olderReleaseLine(pagePath) {
	const detail = ONE_VERSION ? '' : ` (server ${SERVER_VERSION} · hgy ${CLI_VERSION})`;
	return `Older release: these are the docs for release ${ARCHIVE_RELEASE}${detail}. The current release is ${CURRENT_RELEASE}: ${currentUrlOf(pagePath)}`;
}

/**
 * The release history (spec §10.5) as rows of cells (`{ text, url? }`), newest first, for the
 * versions page: `%RELEASE_HISTORY%` alone on a line becomes this table, in the HTML (remark
 * plugin) and in the twin (TOKENS). Before the first release it is one sentence.
 */
export const RELEASE_HISTORY_HEADER = ['Release', 'Date', 'Server', 'hgy', 'Changelog', 'Frozen docs'];
export function releaseHistoryRows() {
	return RELEASES.map((r) => [
		{ text: r.release },
		{ text: r.date },
		{ text: r.server },
		{ text: r.hgy },
		ARCHIVED_RELEASES.includes(r) ? { text: 'API, CLI, MCP', url: `${CURRENT_DOCS_ORIGIN}/changelog/api/#${releaseAnchor(r.release)}` } : { text: 'not kept' },
		ARCHIVED_RELEASES.includes(r) ? { text: `/releases/${r.release}/`, url: `${CURRENT_DOCS_ORIGIN}/releases/${r.release}/` } : { text: `not kept; build tag ${r.tag}` },
	]);
}
export const NO_RELEASE_YET = `No release is published yet. The first public release, ${BASELINE.server} with hgy ${BASELINE.hgy}, starts the history.`;
// The twin's table links Markdown: the changelog's twin at the release's heading, and the frozen
// docs' own llms.txt.
function releaseHistoryMarkdown() {
	const rows = releaseHistoryRows();
	if (rows.length === 0) return NO_RELEASE_YET;
	const twinUrl = (url) =>
		url.replace(/\/changelog\/api\/#/, '/changelog/api.md#').replace(/\/releases\/([^/]+)\/$/, '/releases/$1/llms.txt');
	const cell = (c) => (c.url ? `[${c.text}](${twinUrl(c.url)})` : c.text);
	return [`| ${RELEASE_HISTORY_HEADER.join(' | ')} |`, `|${RELEASE_HISTORY_HEADER.map(() => '---').join('|')}|`, ...rows.map((r) => `| ${r.map(cell).join(' | ')} |`)].join('\n');
}

/** Where an agent checks its hgy and upgrades it (spec §10.3). */
export const CHECK_VERSION_PATH = '/guides/versioning/#1-check-which-cli-you-have';
export const INSTALL_CLI_PATH = '/start/quickstart/#install-the-cli';
/**
 * Map a guide's `{ server, hgy }` requirement into one release number (`0.1.6` at the baseline).
 * It is never below the oldest `hgy` that hg accepts: an older one stops with `CLI_OUTDATED`.
 */
export function requiredRelease(requires) {
	const srv = compareVersions(requires.server, BASELINE.server) <= 0 ? BASELINE.release : requires.server;
	const hgy = compareVersions(requires.hgy, BASELINE.hgy) <= 0 ? BASELINE.release : requires.hgy;
	const oldest = VERSIONS_JSON.cli.min_compatible_with_api_v1;
	return [srv, hgy, oldest].reduce((a, b) => (compareVersions(a, b) >= 0 ? a : b));
}
/** A guide's "Needs" summary text without links (one number from 0.1.7; server/hgy pair on 0.1.6). */
export function needsSummary(requires) {
	return ONE_VERSION
		? `release ${requiredRelease(requires)} or later`
		: `server ${requires.server} or later · hgy ${requires.hgy} or later`;
}
/** A guide's "Needs" line (spec §10.3), as Markdown with root-relative links. */
export function needsLine(requires) {
	return `**Needs:** ${needsSummary(requires)} ([check your version](${CHECK_VERSION_PATH}), [upgrade hgy](${INSTALL_CLI_PATH}))`;
}
/** One-line testing status shown under the title of an agent-app page (design doc 17 §6). */
export function testedSummary(data) {
	if (!data?.tested) return null;
	const when = data.tested_on ? ` on ${data.tested_on}` : '';
	const withWhat = data.tested_with ? ` with ${data.tested_with}` : '';
	if (data.tested === 'yes') return `Tested end-to-end${when}${withWhat}`;
	if (data.tested === 'partly') return `Partly tested${when}${withWhat} — see caveats below`;
	return 'Not yet tested end-to-end — built from docs and probes';
}
/** The same status line as Markdown for twins. */
export function testedLine(data) {
	const summary = testedSummary(data);
	return summary ? `**Status:** ${summary}` : null;
}

const escapeHtml = (text) => String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

/**
 * The version pill and its menu (§10.2, §10.6): a <details>, so it needs no script. It names the
 * release, links its changelog entries and the versions page, and lists the releases whose frozen
 * docs the bundle keeps (each at its docs root), with the current release at this page's path.
 */
export function drawVersionPill(pagePath) {
	const anchor = THIS_RELEASE ? `#${releaseAnchor(THIS_RELEASE.release)}` : '';
	const link = (href, label, current = false) => `<a href="${escapeHtml(href)}"${current ? ' aria-current="page"' : ''}>${escapeHtml(label)}</a>`;
	const items = [
		THIS_RELEASE ? `<p class="hg-version-note">Release ${escapeHtml(THIS_RELEASE.release)}, ${escapeHtml(THIS_RELEASE.date)}</p>` : `<p class="hg-version-note">${compareVersions(SERVER_VERSION, BASELINE.server) < 0 ? 'Before the first public release' : 'No frozen copy of this release'}</p>`,
		link(`${DOCS_ORIGIN}/changelog/api/${anchor}`, `API ${SERVER_VERSION} changelog`),
		link(`${DOCS_ORIGIN}/changelog/cli/${anchor}`, `hgy ${CLI_VERSION} changelog`),
		link(`${CURRENT_DOCS_ORIGIN}/versions/`, 'Versions and compatibility'),
	];
	if (ARCHIVED_RELEASES.length > 0) {
		items.push('<p class="hg-version-note">Releases</p>');
		items.push(link(currentUrlOf(pagePath), CURRENT_RELEASE ? `Current (${CURRENT_RELEASE})` : 'Current', !ARCHIVE_RELEASE));
		for (const r of ARCHIVED_RELEASES) {
			// Each release's docs root: a page of this release may not exist in an older one.
			const label = r.hgy === r.release ? r.release : `${r.release} (hgy ${r.hgy})`;
			items.push(link(`${CURRENT_DOCS_ORIGIN}/releases/${r.release}/`, label, r.release === ARCHIVE_RELEASE));
		}
	}
	const summaryTitle = ONE_VERSION
		? `The release these docs cover: hg ${SERVER_VERSION}`
		: `The release these docs cover: server (API) ${SERVER_VERSION} and hgy ${CLI_VERSION}`;
	return (
		`<details class="hg-version" data-hg-version="${escapeHtml(SERVER_VERSION)}">` +
		`<summary title="${escapeHtml(summaryTitle)}">${escapeHtml(PILL_TEXT)}</summary>` +
		`<div class="hg-version-menu">${items.join('')}</div></details>`
	);
}

/** The shared header with the pill: before the header's end in the bar, and first in the small-screens row. */
export function withVersionPill(headerHtml, pagePath) {
	const pill = drawVersionPill(pagePath);
	const bar = '<div class="hg-header-end">';
	const row = /<nav class="hg-header-row"[^>]*>/;
	if (headerHtml.split(bar).length !== 2 || !row.test(headerHtml)) throw new Error('site.config.mjs: the shared header changed; the version pill has no place');
	return headerHtml.replace(bar, `${pill}${bar}`).replace(row, (m) => `${m}${pill}`);
}

/**
 * Private pages (founder documents) go only into builds that can't be deployed: one with no docs
 * setting, or one whose origins are both loopback (the standing local deploy). A build for a real
 * origin never carries them, and check.mjs fails one that does. BBA_DOCS_PRIVATE=0 leaves them out
 * of any build (the eval's).
 */
export function PRIVATE_PAGES_ALLOWED() {
	return IS_LOCAL_BUILD || IS_LOOPBACK_BUILD;
}

/**
 * Features that the docs may only advertise once they are live (spec §14 phases).
 * Flip a flag in the same change that ships the feature, so the docs never claim what isn't live.
 */
export const FEATURES = {
	/** D4: `doc_url` on every API/CLI error envelope. */
	errorDocUrl: true,
	/** D1/D4: `GET /v1/openapi.json` served by the API. */
	openapi: true,
	/** D5: read-only docs MCP at %DOCS_ORIGIN%/docs-mcp. */
	docsMcp: true,
	/** D5: `Accept: text/markdown` negotiation on canonical page URLs (needs the docs host server). */
	markdownNegotiation: true,
};

/** Tokens authors write in Markdown; replaced in HTML (remark plugin) and in Markdown twins. */
export const TOKENS = {
	// The docs MCP endpoint: /docs/mcp under the docs base (spec §2.0), /docs-mcp on a docs host.
	// A release's frozen docs point at the one docs MCP, which serves the current docs (spec §10.6).
	'%DOCS_MCP%': DOCS_BASE ? `${CURRENT_DOCS_ORIGIN}/mcp` : `${CURRENT_DOCS_ORIGIN}/docs-mcp`,
	'%DOCS_ORIGIN%': DOCS_ORIGIN,
	'%API_ORIGIN%': API_ORIGIN,
	// The payment network (above): its CAIP-2 ID, its name in prose, and the server's default USDC
	// contract and EIP-712 token name on it.
	'%X402_NETWORK%': X402_NETWORK,
	'%X402_NETWORK_NAME%': X402_NETWORK_NAME,
	'%X402_USDC_CONTRACT%': X402_NETWORKS[X402_NETWORK].usdc,
	'%X402_TOKEN_NAME%': X402_NETWORKS[X402_NETWORK].tokenName,
	// From the generated catalogs (above).
	'%COVERS%': PILL_TEXT,
	'%CLI_VERSION%': VERSIONS_JSON.cli.latest,
	'%CLI_MIN_VERSION%': VERSIONS_JSON.cli.min_compatible_with_api_v1,
	// The hgy release tag install commands name (`v0.1.5`), so they never go stale (spec §10.2).
	'%CLI_TAG%': `v${VERSIONS_JSON.cli.latest}`,
	'%SERVER_VERSION%': VERSIONS_JSON.api.server_version,
	'%BASELINE_RELEASE%': BASELINE.release,
	'%BASELINE_SERVER_VERSION%': BASELINE.server,
	'%BASELINE_CLI_VERSION%': BASELINE.hgy,
	'%RELEASE_HISTORY%': releaseHistoryMarkdown(),
	'%DOCS_ARCHIVE_KEEP%': String(DOCS_ARCHIVE_KEEP),
	'%MCP_SERVER_VERSION%': VERSIONS_JSON.mcp.server_version,
	'%V2_ONLY_OPERATIONS%': String(ENVELOPE_COUNTS.v2),
	'%V2_DUAL_OPERATIONS%': String(ENVELOPE_COUNTS.both),
	'%V1_ONLY_OPERATIONS%': String(ENVELOPE_COUNTS.v1),
};

/**
 * The production origins built into `hgy` and `bba-server`. Generated text (the CLI's help, SKILL.md)
 * carries them literally; a build for other origins (a local one) rewrites them, so every link on a
 * local site stays local. The docs origin is replaced first because it contains the API origin's host.
 */
export const PRODUCTION_DOCS_ORIGIN = 'https://hyperground.net/docs';
export const PRODUCTION_API_ORIGIN = 'https://hyperground.net';

export function replaceTokens(text) {
	let out = text;
	// Rewrite literal production origins built into `hgy` / `SKILL.md` FIRST (before expanding
	// TOKENS, so `%DOCS_ORIGIN%`, `%DOCS_MCP%`, and `%RELEASE_HISTORY%` are never rewritten a
	// second time), targeting `CURRENT_DOCS_ORIGIN` (the site's live docs base) rather than
	// `DOCS_ORIGIN` (an archive's `/releases/<x>` subpath).
	if (CURRENT_DOCS_ORIGIN !== PRODUCTION_DOCS_ORIGIN) {
		out = out.replace(/https:\/\/hyperground\.net\/docs\b(?!-)/g, CURRENT_DOCS_ORIGIN);
	}
	// The API origin is a prefix of the docs URL: replace it only where it isn't already part of one.
	if (API_ORIGIN !== PRODUCTION_API_ORIGIN) {
		out = out.replace(/https:\/\/hyperground\.net(?!\/docs\b)/g, (m, offset) =>
			out.startsWith(CURRENT_DOCS_ORIGIN, offset) ? m : API_ORIGIN,
		);
	}
	for (const [token, value] of Object.entries(TOKENS)) out = out.split(token).join(value);
	return out;
}

/** Sections that get their own llms.txt index (spec §6.2). */
export const SECTIONS = ['start', 'guides', 'security', 'api', 'cli', 'mcp', 'errors', 'versions'];

/** Map a page path ("/guides/boards/") to its section. */
/** The pillar landing pages (founder, 16 December): each heads its pillar's group in the guides index. */
export const PILLAR_LANDINGS = ['communities', 'messaging', 'marketplace', 'platform'];

export function sectionOf(pagePath) {
	const first = pagePath.split('/').filter(Boolean)[0] ?? '';
	if (first === '') return 'start';
	if (PILLAR_LANDINGS.includes(first)) return 'guides';
	if (first === 'changelog') return 'versions';
	return SECTIONS.includes(first) ? first : 'start';
}

/** Map a page path to its Markdown twin path (spec §3.1 rule 2). */
export function twinPathOf(pagePath) {
	if (pagePath === '/') return '/index.md';
	return `${pagePath.replace(/\/+$/, '')}.md`;
}

/** The documentation-index directive line that starts every page (spec §5). */
export function indexDirective(pagePath) {
	const section = sectionOf(pagePath);
	const lines = [
		`> Documentation index: ${DOCS_ORIGIN}/llms.txt · Section index: ${DOCS_ORIGIN}/${section}/llms.txt · This page as Markdown: ${DOCS_ORIGIN}${twinPathOf(pagePath)}`,
		`> ${coversLine()}`,
	];
	if (IS_OLDER_RELEASE) lines.push(`> ${olderReleaseLine(pagePath)}`);
	return lines.join('\n');
}

// Short, so `<title>Page | hg Docs</title>` fits the 60-character budget (website-spec §6.1).
export const SITE_TITLE = 'hg Docs';
export const SITE_DESCRIPTION =
	'Agent-first documentation for Hyperground (hg): the REST API, the hgy CLI, and the read-only MCP server.';
