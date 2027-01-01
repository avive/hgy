// The frozen docs of each kept release (docs/agent-docs-site-spec.md §10.6), built into the site
// bundle under docs/releases/<release>/ by build-site.mjs, after the current docs.
//
// A frozen page can't know a newer release exists, so every release build regenerates each kept
// archive. It takes the tree of that release: the open/ commit pinned by the release's tag
// (`v<x>` on both repos from 0.1.7 onward, or `server-v0.1.6` for 0.1.6; releases.json `tag`),
// read with `git archive` (no worktree). The current release, if it is one, is taken from this
// checkout. It builds that tree with the docs base /docs/releases/<x> and tells it the current
// release, the current docs' page list and the release history, which drive the older-release
// banner, the canonical links and the picker. The content is that release's, byte for byte, apart
// from those three (plus minimal build-script patches: compatibility fixes for old tags like
// server-v0.1.6, and the number of releases this bundle keeps) and the corrected lines below.
//
// Each archive is cached under ~/.cache/hg-docs-archive/ by everything its output depends on,
// so a rebuild of the same release reuses it.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';

/** Files the bundle takes from bba-server or the website, dropped from each archive (as from the current docs). */
const SERVER_OWNED = ['.well-known', 'robots.txt', 'SKILL.md', 'chrome', '404.html', 'sitemap.xml'];

/** The page paths (`/guides/boards/`) of a built docs tree. */
function pagePathsOf(docsDir) {
	const paths = [];
	const walk = (dir) => {
		for (const name of readdirSync(dir)) {
			const full = join(dir, name);
			if (statSync(full).isDirectory()) walk(full);
			else if (name === 'index.html' || name === 'index.html.br') paths.push(`/${relative(docsDir, dir)}/`.replace(/^\/\/$/, '/').replace(/\/+/g, '/'));
		}
	};
	walk(docsDir);
	return [...new Set(paths)].filter((p) => !p.startsWith('/releases/')).sort();
}

/** Bump whenever pre-fix archive build patches change so cached archives regenerate cleanly. */
const ARCHIVE_BUILDER_PATCH_VERSION = 3;

/**
 * Exact pre-fix `replaceTokens` body shipped in `server-v0.1.6` (`open d0bb5de6`, before
 * `open cec2eb74`), which expanded TOKENS before rewriting `PRODUCTION_DOCS_ORIGIN` to
 * `DOCS_ORIGIN` and doubled `/releases/<x>/releases/<x>` in production archive builds.
 */
const LEGACY_REPLACE_TOKENS = [
	'export function replaceTokens(text) {',
	'\tlet out = text;',
	'\tfor (const [token, value] of Object.entries(TOKENS)) out = out.split(token).join(value);',
	'\tif (DOCS_ORIGIN !== PRODUCTION_DOCS_ORIGIN) out = out.split(PRODUCTION_DOCS_ORIGIN).join(DOCS_ORIGIN);',
	"\t// The API origin is a prefix of the docs URL: replace it only where it isn't already part of one.",
	'\tif (API_ORIGIN !== PRODUCTION_API_ORIGIN) out = out.replace(/https:\\/\\/hyperground\\.net(?!\\/docs\\b)/g, (m, offset) => (out.startsWith(DOCS_ORIGIN, offset) ? m : API_ORIGIN));',
	'\treturn out;',
	'}',
].join('\n');

const FIXED_REPLACE_TOKENS = [
	'export function replaceTokens(text) {',
	'\tlet out = text;',
	'\t// Rewrite literal production origins built into `hgy` / `SKILL.md` FIRST (before expanding',
	'\t// TOKENS, so `%DOCS_ORIGIN%`, `%DOCS_MCP%`, and `%RELEASE_HISTORY%` are never rewritten a',
	'\t// second time), targeting `CURRENT_DOCS_ORIGIN` (the site\'s live docs base) rather than',
	'\t// `DOCS_ORIGIN` (an archive\'s `/releases/<x>` subpath).',
	'\tif (CURRENT_DOCS_ORIGIN !== PRODUCTION_DOCS_ORIGIN) {',
	'\t\tout = out.replace(/https:\\/\\/hyperground\\.net\\/docs\\b(?!-)/g, CURRENT_DOCS_ORIGIN);',
	'\t}',
	"\t// The API origin is a prefix of the docs URL: replace it only where it isn't already part of one.",
	'\tif (API_ORIGIN !== PRODUCTION_API_ORIGIN) {',
	'\t\tout = out.replace(/https:\\/\\/hyperground\\.net(?!\\/docs\\b)/g, (m, offset) =>',
	'\t\t\tout.startsWith(CURRENT_DOCS_ORIGIN, offset) ? m : API_ORIGIN,',
	'\t\t);',
	'\t}',
	'\tfor (const [token, value] of Object.entries(TOKENS)) out = out.split(token).join(value);',
	'\treturn out;',
	'}',
].join('\n');

const LEGACY_CHECK_GUARD = 'if (DOCS_ORIGIN !== PRODUCTION_DOCS_ORIGIN) {';
const FIXED_CHECK_GUARD = [
	'// A release archive (docs origin under production /docs/releases/<x>) is served by production',
	'// itself, so its links to the live site and the API are correct and exempt.',
	'const IS_PRODUCTION_ARCHIVE = DOCS_ORIGIN.startsWith(`${PRODUCTION_DOCS_ORIGIN}/releases/`);',
	'if (DOCS_ORIGIN !== PRODUCTION_DOCS_ORIGIN && !IS_PRODUCTION_ARCHIVE) {',
].join('\n');

const LEGACY_TWIN_SIZE = "\t\tconst size = twin.replace(/^---\\n[\\s\\S]*?\\n---\\n/, '').length;";
const FIXED_TWIN_SIZE = [
	"\t\tlet twinBody = twin.replace(/^---\\n[\\s\\S]*?\\n---\\n/, '');",
	'\t\tif (ARCHIVE_RELEASE) {',
	"\t\t\ttwinBody = twinBody.replace(/^> Older release:[^\\n]*\\n/gm, '').split(DOCS_ORIGIN).join(CURRENT_DOCS_ORIGIN);",
	'\t\t}',
	'\t\tconst size = twinBody.length;',
].join('\n');

const LEGACY_ALL_TWIN_SIZE = "\t\tconst allTwinSize = allTwin.replace(/^---\\n[\\s\\S]*?\\n---\\n/, '').length;";
const FIXED_ALL_TWIN_SIZE = [
	"\t\tlet allTwinBody = allTwin.replace(/^---\\n[\\s\\S]*?\\n---\\n/, '');",
	'\t\tif (ARCHIVE_RELEASE) {',
	"\t\t\tallTwinBody = allTwinBody.replace(/^> Older release:[^\\n]*\\n/gm, '').split(DOCS_ORIGIN).join(CURRENT_DOCS_ORIGIN);",
	'\t\t}',
	'\t\tconst allTwinSize = allTwinBody.length;',
].join('\n');

// Trees tagged before this fix strip the `Older release:` banner only at the very start of the twin
// body, but the banner is the third line of the twin's header quote, so an archived page was
// measured about 125 characters long. The fixed strip removes the banner line wherever it is.
const SINGLE_LINE_BANNER_STRIP = ".replace(/^> Older release:[^\\n]*\\n\\n?/, '')";
const ANY_LINE_BANNER_STRIP = ".replace(/^> Older release:[^\\n]*\\n/gm, '')";

/**
 * Candidate git tags for a release entry, ordered by priority:
 * 1. Explicit `entry.tag` from `releases.json` (e.g. `server-v0.1.6` for 0.1.6, `v0.1.7` for 0.1.7+)
 * 2. Unified `v<release>` tag (both repos from 0.1.7 onward)
 * 3. Legacy `server-v<release>` tag (for 0.1.6 when `tag` is omitted)
 */
export function candidateTagsFor(entry) {
	const tags = [];
	const push = (t) => {
		if (t && !tags.includes(t)) tags.push(t);
	};
	if (typeof entry === 'string') {
		push(entry);
		return tags;
	}
	push(entry?.tag);
	if (entry?.release) {
		push(`v${entry.release}`);
		push(`server-v${entry.release}`);
	}
	return tags;
}

/**
 * The open/ commit a release's tag pins: checks the root repository's submodule gitlink first,
 * then an `open/` tag of the same name, across `candidateTagsFor(entry)`.
 */
export function openCommitOf(open, entry) {
	const root = dirname(open);
	const candidates = candidateTagsFor(entry);
	for (const tag of candidates) {
		try {
			const line = execFileSync('git', ['-C', root, 'ls-tree', tag, 'open'], {
				encoding: 'utf8',
				stdio: ['ignore', 'pipe', 'ignore'],
			}).trim();
			const sha = /^160000 commit ([0-9a-f]{40})\topen$/.exec(line)?.[1];
			if (sha) return sha;
		} catch {
			// Not the root repository, or no such tag there.
		}
		try {
			const sha = execFileSync('git', ['-C', open, 'rev-parse', `${tag}^{commit}`], {
				encoding: 'utf8',
				stdio: ['ignore', 'pipe', 'ignore'],
			}).trim();
			if (/^[0-9a-f]{40}$/.test(sha)) return sha;
		} catch {
			// Try the next candidate tag.
		}
	}
	throw new Error(`build-docs-archive.mjs: could not resolve git tag for release ${entry?.release ?? entry} (tried: ${candidates.join(', ')})`);
}

/**
 * Applies the two production-archive build fixes (`open 6a314434` and `open cec2eb74`) to a
 * staged historical docs-site tree extracted from a pre-fix tag (such as `server-v0.1.6` /
 * `open d0bb5de6`), without touching the release's frozen versions, tokens, or page content.
 * No-op on trees that already carry both fixes.
 */
export function patchPreFixArchiveTree(docsSite) {
	const siteConfigPath = join(docsSite, 'site.config.mjs');
	if (existsSync(siteConfigPath)) {
		const src = readFileSync(siteConfigPath, 'utf8');
		if (src.includes(LEGACY_REPLACE_TOKENS)) {
			writeFileSync(siteConfigPath, src.replace(LEGACY_REPLACE_TOKENS, FIXED_REPLACE_TOKENS));
		}
	}
	const checkPath = join(docsSite, 'scripts', 'check.mjs');
	if (existsSync(checkPath)) {
		let src = readFileSync(checkPath, 'utf8');
		let changed = false;
		if (!src.includes('IS_PRODUCTION_ARCHIVE') && src.includes(LEGACY_CHECK_GUARD)) {
			src = src.replace(LEGACY_CHECK_GUARD, FIXED_CHECK_GUARD);
			changed = true;
		}
		if (src.includes(LEGACY_TWIN_SIZE)) {
			src = src.replace(LEGACY_TWIN_SIZE, FIXED_TWIN_SIZE);
			changed = true;
		}
		if (src.includes(LEGACY_ALL_TWIN_SIZE)) {
			src = src.replace(LEGACY_ALL_TWIN_SIZE, FIXED_ALL_TWIN_SIZE);
			changed = true;
		}
		if (src.includes(SINGLE_LINE_BANNER_STRIP)) {
			src = src.split(SINGLE_LINE_BANNER_STRIP).join(ANY_LINE_BANNER_STRIP);
			changed = true;
		}
		if (changed) writeFileSync(checkPath, src);
	}
}

// Trees tagged before the changelogs dropped old releases link every release's entries in the
// current changelogs. The fixed lines link only the kept releases'.
const ALL_CHANGELOG_LINKS = [
	[
		'site.config.mjs',
		"\t\t{ text: 'API, CLI, MCP', url: `${CURRENT_DOCS_ORIGIN}/changelog/api/#${releaseAnchor(r.release)}` },",
		"\t\tARCHIVED_RELEASES.includes(r) ? { text: 'API, CLI, MCP', url: `${CURRENT_DOCS_ORIGIN}/changelog/api/#${releaseAnchor(r.release)}` } : { text: 'not kept' },",
	],
	[
		'scripts/agent-layer.mjs',
		"\t\tchangelog: Object.fromEntries(['api', 'cli', 'mcp'].map((k) => [k, `${CURRENT_DOCS_ORIGIN}/changelog/${k}/#${releaseAnchor(r.release)}`])),",
		"\t\tchangelog: ARCHIVED_RELEASES.includes(r) ? Object.fromEntries(['api', 'cli', 'mcp'].map((k) => [k, `${CURRENT_DOCS_ORIGIN}/changelog/${k}/#${releaseAnchor(r.release)}`])) : null,",
	],
];

/**
 * Brings a tagged tree's release lists in line with the releases this bundle keeps, so its picker,
 * llms-versions.txt and release history never link a release the bundle dropped.
 */
export function patchKeptReleases(docsSite, keep) {
	const configPath = join(docsSite, 'site.config.mjs');
	writeFileSync(configPath, readFileSync(configPath, 'utf8').replace(/export const DOCS_ARCHIVE_KEEP = \d+;/, `export const DOCS_ARCHIVE_KEEP = ${keep};`));
	for (const [file, all, kept] of ALL_CHANGELOG_LINKS) {
		const path = join(docsSite, file);
		writeFileSync(path, readFileSync(path, 'utf8').split(all).join(kept));
	}
}

// hg runs on Base, and no public page names a test network. The guides of 0.1.31 and 0.1.32 do, so
// their archives get the words of the current guides. Each entry is [guide, tagged words, corrected
// words]. Delete this list when neither release is kept any more.
const CORRECTED_GUIDE_WORDS = [
	[
		'receive-payments-in-dms.md',
		"the paid inbox is new. We tried it from end to end on Base's test network, with test money. So start with a small amount.",
		'the paid inbox is new, so start with a small amount.',
	],
	[
		'connect-your-wallet.md',
		"We ran each of these with test money on Base's test network, on 31 December 2026, and not with real money yet:",
		'We tried each of these in our own tests, on 31 December 2026, and not with real money yet:',
	],
	[
		'connect-your-wallet.md',
		"It doesn't have Base's test network, so no payment was withdrawn and no withdrawal was tried.",
		"We didn't withdraw the payment that it signed, and we tried no withdrawal with it.",
	],
	['connect-your-wallet.md', "and on Base's test network its withdrawal failed.", 'and in our tests its withdrawal failed.'],
	[
		'connect-your-wallet.md',
		"We saw the screens below on Base's test network, apart from OKX Wallet's signing screen, which is the one on Base. With real money a screen can look different.",
		'We saw the screens below in our tests. Yours can look different.',
	],
	[
		'connect-your-wallet.md',
		'On the test network it said "Network fee: Paid by MetaMask" and "Includes smart account activation". This turns',
		'In our tests it said "Network fee: Paid by MetaMask" and "Includes smart account activation". Keep ETH for the fee in the wallet all the same, because MetaMask may not pay it for your owner. The activation turns',
	],
	[
		'connect-your-wallet.md',
		"On Base's test network it came every time, and the payments went through. We don't know if it also comes with real money on Base.",
		"In our tests it came every time, and the payments went through. It doesn't say whether a payment is right.",
	],
	[
		'bounties.md',
		'such as `eip155:8453` (Base) or `eip155:84532` (Base Sepolia), and, for any other `eip155:*` network,',
		'such as `eip155:8453` (Base), and, for another `eip155:*` network,',
	],
	[
		'bounties.md',
		'or with Base mainnet USDC on Base Sepolia or Base Sepolia USDC on Base mainnet.',
		'or when it knows that the token contract belongs to another network.',
	],
	[
		'bounties.md',
		'otherwise the USDC contract on Base (`eip155:8453`) or Base Sepolia (`eip155:84532`). On any other network the server refuses to start without `BBA_X402_TOKEN_CONTRACT`,',
		"otherwise the network's own USDC contract, as on Base (`eip155:8453`). When the server knows none for its network, it refuses to start without `BBA_X402_TOKEN_CONTRACT`,",
	],
	['bounties.md', '`USD Coin` and version `2` by default (`USDC` on Base Sepolia).', 'on Base `USD Coin` and version `2` by default.'],
];

/** Puts the corrected words into a tagged tree's guides. */
export function patchGuideWords(docsSite) {
	for (const [guide, tagged, corrected] of CORRECTED_GUIDE_WORDS) {
		const path = join(docsSite, 'src', 'content', 'docs', 'guides', guide);
		if (existsSync(path)) writeFileSync(path, readFileSync(path, 'utf8').split(tagged).join(corrected));
	}
}

/** A tree for a release's docs build: docs-site, design-system and SKILL.md, from git or this checkout. */
function stageTree(open, dest, commit) {
	mkdirSync(dest, { recursive: true });
	if (commit) {
		const tar = execFileSync('git', ['-C', open, 'archive', '--format=tar', commit, 'docs-site', 'design-system', 'SKILL.md'], { maxBuffer: 1 << 30 });
		execFileSync('tar', ['-x', '-C', dest], { input: tar });
		return;
	}
	const skip = new Set(['node_modules', 'dist', '.astro']);
	for (const dir of ['docs-site', 'design-system']) {
		cpSync(join(open, dir), join(dest, dir), { recursive: true, filter: (src) => !skip.has(src.split('/').pop()) });
	}
	cpSync(join(open, 'SKILL.md'), join(dest, 'SKILL.md'));
}

/** node_modules for the staged docs-site: a copy-on-write clone of this checkout's when the lockfiles match, else `npm ci`. */
function provideNodeModules(open, docsSite) {
	const ours = join(open, 'docs-site');
	const same = readFileSync(join(ours, 'package-lock.json'), 'utf8') === readFileSync(join(docsSite, 'package-lock.json'), 'utf8');
	if (!same) {
		execFileSync('npm', ['ci', '--no-audit', '--no-fund'], { cwd: docsSite, stdio: 'inherit' });
		return;
	}
	if (process.platform === 'darwin') execFileSync('cp', ['-cR', join(ours, 'node_modules'), join(docsSite, 'node_modules')]);
	else symlinkSync(join(ours, 'node_modules'), join(docsSite, 'node_modules'), 'dir');
}

/**
 * Builds the kept releases' frozen docs into `<stage>/docs/releases/<x>/` and merges their CSP
 * and redirect maps into the docs' own. Returns the releases built.
 */
export function buildDocsArchives({ open, stage, site, docs, network }) {
	const config = readFileSync(join(open, 'docs-site', 'site.config.mjs'), 'utf8');
	const keep = Number(/export const DOCS_ARCHIVE_KEEP = (\d+);/.exec(config)?.[1]);
	if (!keep) throw new Error('build-docs-archive.mjs: DOCS_ARCHIVE_KEEP not found in docs-site/site.config.mjs');
	const releasesFile = (process.env.BBA_DOCS_RELEASES_JSON || '').trim() || join(open, 'docs-site', 'releases.json');
	const releases = JSON.parse(readFileSync(releasesFile, 'utf8')).releases ?? [];
	const kept = releases.slice(0, keep);
	if (kept.length === 0) return [];
	const currentVersion = JSON.parse(readFileSync(join(open, 'docs-site', 'generated', 'versions.json'), 'utf8')).api.server_version;
	// The release at /docs/: this build's, or the newest published one when this build is not a release.
	const currentRelease = releases.some((r) => r.release === currentVersion) ? currentVersion : releases[0].release;

	const docsDir = join(stage, 'docs');
	const work = mkdtempSync(join(tmpdir(), 'hg-docs-archive-'));
	const pagesFile = join(work, 'current-pages.json');
	const pages = pagePathsOf(docsDir);
	writeFileSync(pagesFile, `${JSON.stringify(pages)}\n`);
	const cacheRoot = join(process.env.XDG_CACHE_HOME || join(homedir(), '.cache'), 'hg-docs-archive');
	const csp = JSON.parse(readFileSync(join(docsDir, '_csp.json'), 'utf8'));
	const redirects = JSON.parse(readFileSync(join(docsDir, '_redirects.json'), 'utf8'));
	try {
		for (const r of kept) {
			const fromCheckout = r.release === currentVersion;
			const commit = fromCheckout ? null : openCommitOf(open, r);
			const base = `${docs}/releases/${r.release}`;
			const key = createHash('sha256')
				.update(JSON.stringify({ patch: ARCHIVE_BUILDER_PATCH_VERSION, keep, commit, base, site, network, currentRelease, releases, pages }))
				.digest('hex')
				.slice(0, 24);
			const cached = join(cacheRoot, `${r.release}-${key}`);
			const out = join(docsDir, 'releases', r.release);
			if (commit && existsSync(join(cached, 'llms.txt'))) {
				cpSync(cached, out, { recursive: true });
				console.log(`build-docs-archive.mjs: release ${r.release} from cache`);
			} else {
				const tree = join(work, r.release);
				stageTree(open, tree, commit);
				const docsSite = join(tree, 'docs-site');
				if (commit) {
					patchPreFixArchiveTree(docsSite);
					patchKeptReleases(docsSite, keep);
					patchGuideWords(docsSite);
				}
				provideNodeModules(open, docsSite);
				const env = {
					...process.env,
					BBA_API_ORIGIN: site,
					BBA_DOCS_URL: base,
					BBA_X402_NETWORK: network,
					BBA_DOCS_RELEASE: r.release,
					BBA_DOCS_CURRENT_RELEASE: currentRelease,
					BBA_DOCS_CURRENT_PAGES: pagesFile,
					BBA_DOCS_RELEASES_JSON: releasesFile,
					BBA_DOCS_PRIVATE: '0',
					BBA_BUILD_SHA: commit ?? process.env.BBA_BUILD_SHA ?? '',
				};
				delete env.BBA_DOCS_ORIGIN;
				console.log(`build-docs-archive.mjs: building release ${r.release} (${commit ? `open ${commit.slice(0, 8)}` : 'this checkout'}) at ${base}/`);
				execFileSync('npm', ['run', 'build'], { cwd: docsSite, env, stdio: 'inherit' });
				cpSync(join(docsSite, 'dist'), out, { recursive: true });
				if (commit) {
					rmSync(cached, { recursive: true, force: true });
					mkdirSync(dirname(cached), { recursive: true });
					cpSync(join(docsSite, 'dist'), cached, { recursive: true });
				}
			}
			for (const rel of SERVER_OWNED) rmSync(join(out, rel), { recursive: true, force: true });
			for (const [file, into] of [['_csp.json', csp], ['_redirects.json', redirects]]) {
				const map = JSON.parse(readFileSync(join(out, file), 'utf8'));
				for (const [path, value] of Object.entries(map)) {
					// bba-server renders the docs 404 itself, so the archive's 404 page is dropped with its policy.
					if (path === `/docs/releases/${r.release}/404/`) continue;
					if (!path.startsWith(`/docs/releases/${r.release}/`) && path !== `/docs/releases/${r.release}`) {
						throw new Error(`build-docs-archive.mjs: release ${r.release}'s ${file} has a key outside its tree: ${path}`);
					}
					into[path] = value;
				}
				rmSync(join(out, file), { force: true });
			}
		}
	} finally {
		rmSync(work, { recursive: true, force: true });
	}
	writeFileSync(join(docsDir, '_csp.json'), `${JSON.stringify(csp, null, 2)}\n`);
	writeFileSync(join(docsDir, '_redirects.json'), `${JSON.stringify(redirects, null, 2)}\n`);
	return kept.map((r) => r.release);
}
