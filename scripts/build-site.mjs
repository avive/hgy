// One site bundle: the website at the root and the docs under /docs (docs/agent-docs-site-spec.md
// §2.0; founder, 13 December: "so updating the docs is just updating the site").
//
//   npm run build:site            (in open/)
//
// 1. Builds the docs (docs-site, Starlight with base /docs), the website (website) and, when this
//    tree has open/bbs/package.json, the hg BBS (bbs, a Vite app with base /bbs/;
//    docs/design/22-public-bbs.md §9), each with its own checks, for the same two addresses:
//    BBA_API_ORIGIN (the site's origin) and BBA_DOCS_URL (the docs base URL on that origin, ending
//    in /docs). Unset, both are the standing local deploy's: http://127.0.0.1:18480 and
//    http://127.0.0.1:18480/docs. All also get one payment network, BBA_X402_NETWORK: unset,
//    eip155:84532 (Base Sepolia) for a local build and eip155:8453 (Base) for a deploy build; a
//    test deployment sets eip155:84532. Older trees and tags without open/bbs build as before.
// 2. Merges them into site-dist/: the website's dist/ at the root, the docs' dist/ under docs/.
//    The docs' agent-skills discovery files move to the root's .well-known/; their robots.txt,
//    SKILL.md and api-catalog are dropped, since bba-server serves those itself.
// 2a. The BBS's raw dist/ goes under bbs/, less two files: its manifest _bbs.json (read, never
//    shipped) and its Markdown twin bbs.md, which goes to the root as /bbs.md only once _bbs.json
//    says `linked: true`, and is dropped otherwise. Its page joins _pages.json (unlinked: no twin
//    and noindex; linked: the twin and indexed) with any script hashes it names, and, once linked,
//    gets a line in the site's sitemap-site.xml and, with its address alone, in llms.txt.
// 2b. Builds the frozen docs of the newest published releases into docs/releases/<x>/
//    (build-docs-archive.mjs; docs/agent-docs-site-spec.md §10.6).
// 3. Writes one _csp.json (every page's policy, keyed by its URL path, /bbs/ included) and one
//    _redirects.json, and packages every compressible text file strictly as `.br` (no raw copy and
//    no `.gz` copy), the BBS's included.
// 4. Verifies the `.br`-only packaging invariant and checks every root-relative link and asset in
//    every HTML page, Markdown twin and llms.txt of the bundle resolves inside it, apart from the
//    paths bba-server answers itself (/v1/, the readable pages /c/, /b/, /@ and /p/, /mcp, /SKILL.md, /health, …).
// 4b. When the bundle holds the BBS, loads it as bba-server will: /bbs/ maps to bbs/index.html.br,
//    every asset that page names exists at its own root-relative path, its inline scripts are
//    hashed, _csp.json has /bbs/, and /bbs.md exists exactly when it is linked (unlinked: no
//    bbs.md anywhere, `markdown: null`, `noindex: true`, and no other page, sitemap or llms.txt
//    names it).
//
// `--check-only` builds and writes nothing: it re-runs steps 4 and 4b on the site-dist/ already built.
// bba-server serves site-dist/ with --site-dir. A docs change ships by rebuilding and redeploying it.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { brotliDecompressSync } from 'node:zlib';
import { buildDocsArchives } from './build-docs-archive.mjs';

const OPEN = fileURLToPath(new URL('..', import.meta.url));
const OUT_OVERRIDE = (process.env.BBA_SITE_OUT_DIR ?? '').trim();
const OUT = OUT_OVERRIDE ? resolve(OUT_OVERRIDE) : join(OPEN, 'site-dist');
const OUT_PARENT = dirname(OUT);
const OUT_NAME = basename(OUT);
if (!OUT_NAME || OUT === OUT_PARENT) {
	console.error(`build-site.mjs: invalid BBA_SITE_OUT_DIR (${OUT})`);
	process.exit(1);
}
const strip = (url) => url.replace(/\/+$/, '');

const SITE = strip(process.env.BBA_API_ORIGIN || 'http://127.0.0.1:18480');
const DOCS = strip(process.env.BBA_DOCS_URL || `${SITE}/docs`);
const docsUrl = new URL(DOCS);
if (docsUrl.origin !== new URL(SITE).origin || docsUrl.pathname !== '/docs') {
	console.error(`build-site.mjs: the docs must be at ${SITE}/docs (got BBA_DOCS_URL=${DOCS})`);
	process.exit(1);
}
// The payment network both builds render: BBA_X402_NETWORK, the server's own setting. Unset, a local
// build (a loopback site origin) is for Base Sepolia and a deploy build for Base (founder, 14 December:
// testnet for local and test builds, mainnet for production). Both builds get the one value, and the
// website's manifest must name it (website-spec §9).
const LOCAL_SITE = /^http:\/\/(127\.0\.0\.1|localhost|\[::1\]|[a-z0-9-]+\.localhost)(:\d+)?$/.test(SITE);
const X402_NETWORK = (process.env.BBA_X402_NETWORK ?? '').trim().toLowerCase() || (LOCAL_SITE ? 'eip155:84532' : 'eip155:8453');
if (!['eip155:8453', 'eip155:84532'].includes(X402_NETWORK)) {
	console.error(`build-site.mjs: BBA_X402_NETWORK must be eip155:8453 (Base) or eip155:84532 (Base Sepolia) (got ${process.env.BBA_X402_NETWORK})`);
	process.exit(1);
}
const env = { ...process.env, BBA_API_ORIGIN: SITE, BBA_DOCS_URL: DOCS, BBA_X402_NETWORK: X402_NETWORK };
delete env.BBA_DOCS_ORIGIN;

const run = (dir) => execFileSync('npm', ['--prefix', join(OPEN, dir), 'run', 'build'], { env, stdio: 'inherit' });
// `--check-only` re-runs step 4 on the site-dist/ already built.
const CHECK_ONLY = process.argv.includes('--check-only');
// Build and verify inside a unique sibling staging directory (`site-dist.building-<pid>`) and
// rename into `site-dist/` only after `.br`-only compression and link checks pass so concurrent
// readers (for example, site integration tests) never observe a half-built or uncompressed bundle.
const STAGE = join(OUT_PARENT, `${OUT_NAME}.building-${process.pid}`);
const TARGET = CHECK_ONLY ? OUT : STAGE;
const cleanupStage = () => {
	if (!CHECK_ONLY) rmSync(STAGE, { recursive: true, force: true });
};
// The hg BBS (docs/design/22-public-bbs.md §9) is built only by trees that have it.
const BBS_APP = existsSync(join(OPEN, 'bbs', 'package.json'));
const BBS_DIST = join(OPEN, 'bbs', 'dist');
// `--reuse-website` keeps the website's last dist/ (for docs-only iteration).
if (!CHECK_ONLY) {
	run('docs-site');
	if (!process.argv.includes('--reuse-website')) run('website');
	if (BBS_APP) run('bbs');
}

// 2. Merge into the staging directory, after checking that the website's dist/ (perhaps reused)
// was built for the same network.
if (!CHECK_ONLY) {
const builtFor = JSON.parse(readFileSync(join(OPEN, 'website', 'dist', '_pages.json'), 'utf8')).x402Network;
if (builtFor !== X402_NETWORK) {
	console.error(`build-site.mjs: the website was built for ${builtFor ?? 'no network'}, the docs for ${X402_NETWORK} (rebuild without --reuse-website)`);
	process.exit(1);
}
mkdirSync(OUT_PARENT, { recursive: true });
rmSync(STAGE, { recursive: true, force: true });
cpSync(join(OPEN, 'website', 'dist'), STAGE, { recursive: true, preserveTimestamps: true });
cpSync(join(OPEN, 'docs-site', 'dist'), join(STAGE, 'docs'), { recursive: true, preserveTimestamps: true });
// bba-server answers /SKILL.md, /robots.txt and every /.well-known/ route itself, with the skills
// indexes' digest over the bytes it serves (spec §2.0), so the docs' copies are dropped. Keep a
// root copy of SKILL.md so compress-the-build.ts ships SKILL.md.br for GET /SKILL.md (bba-server
// verifies SHA3-256 identity equality with its embedded SKILL.md before serving). Drop `.vite/`
// build metadata and `docs/404.html` (bba-server renders docs 404 dynamically).
if (existsSync(join(STAGE, 'docs', 'SKILL.md'))) cpSync(join(STAGE, 'docs', 'SKILL.md'), join(STAGE, 'SKILL.md'));
rmSync(join(STAGE, '.vite'), { recursive: true, force: true });
for (const rel of ['.well-known', 'robots.txt', 'SKILL.md', 'chrome', '404.html']) rmSync(join(STAGE, 'docs', rel), { recursive: true, force: true });

// 2a. The BBS (docs/design/22-public-bbs.md §9 steps 2 to 4). Its dist/ is raw: the merged `.br`
// pass of step 3b packages it with everything else.
if (BBS_APP) {
	try {
		const manifest = JSON.parse(readFileSync(join(BBS_DIST, '_bbs.json'), 'utf8'));
		const { linked, title, description } = manifest;
		const extraHashes = manifest.scriptHashes ?? [];
		const oneLine = (s) => typeof s === 'string' && s.length > 0 && s.trim() === s && !/[\u0000-\u001f\u007f]/.test(s);
		if (typeof linked !== 'boolean' || !oneLine(title) || /[[\]]/.test(title) || !oneLine(description)) {
			throw new Error('bbs/dist/_bbs.json needs `linked` (true or false) and a one-line `title` (no brackets) and `description`');
		}
		if (!Array.isArray(extraHashes) || extraHashes.some((h) => typeof h !== 'string' || !/^'sha(256|384|512)-[A-Za-z0-9+/]+={0,2}'$/.test(h))) {
			throw new Error("bbs/dist/_bbs.json `scriptHashes` must be a list of CSP hash sources ('sha256-…')");
		}
		if (linked && !existsSync(join(BBS_DIST, 'bbs.md'))) throw new Error('bbs/dist/_bbs.json says linked, but bbs/dist/bbs.md, the twin, is missing');
		for (const rel of ['bbs', 'bbs.md']) {
			if (existsSync(join(STAGE, rel))) throw new Error(`the website or the docs already put ${rel} at the bundle's root, where the BBS goes`);
		}
		const skip = new Set([join(BBS_DIST, '_bbs.json'), join(BBS_DIST, 'bbs.md')]);
		cpSync(BBS_DIST, join(STAGE, 'bbs'), { recursive: true, preserveTimestamps: true, filter: (src) => !skip.has(src) });
		rmSync(join(STAGE, 'bbs', '.vite'), { recursive: true, force: true });
		// bba-server serves /bbs.md only from the root, and a twin is served indexable whatever the page
		// says, so the twin ships only once the BBS is linked.
		if (linked) cpSync(join(BBS_DIST, 'bbs.md'), join(STAGE, 'bbs.md'), { preserveTimestamps: true });

		// Merge the manifest before step 3 builds each page's CSP from it.
		const sitePages = JSON.parse(readFileSync(join(STAGE, '_pages.json'), 'utf8'));
		sitePages.pages = { ...(sitePages.pages ?? {}), '/bbs/': { file: 'bbs/index.html', markdown: linked ? '/bbs.md' : null, noindex: !linked } };
		sitePages.scriptHashes = [...new Set([...(sitePages.scriptHashes ?? []), ...extraHashes])];
		writeFileSync(join(STAGE, '_pages.json'), `${JSON.stringify(sitePages, null, 2)}\n`);

		// Once linked, the site's page sitemap (the one sitemap.xml's index names) and llms.txt list it;
		// llms.txt keeps the website's 4 KB cap (website-spec §6.2), which a build for a local http://
		// address is not held to: its installer command is the longer GitHub one.
		if (linked) {
			const sitemapFile = join(STAGE, existsSync(join(STAGE, 'sitemap-site.xml')) ? 'sitemap-site.xml' : 'sitemap.xml');
			const sitemap = readFileSync(sitemapFile, 'utf8');
			if (sitemap.split('</urlset>').length !== 2) throw new Error(`${basename(sitemapFile)} has no single </urlset> for the /bbs/ line`);
			writeFileSync(sitemapFile, sitemap.replace('</urlset>', `<url><loc>${SITE}/bbs/</loc></url>\n</urlset>`));
			const llmsFile = join(STAGE, 'llms.txt');
			let llms = readFileSync(llmsFile, 'utf8');
			if (!llms.endsWith('\n')) llms += '\n';
			// At the end of the website's `## Pages` section, or at the end of the file without one; a
			// blank line first unless the section already ends in a list.
			const pagesAt = llms.indexOf('\n## Pages\n');
			const nextAt = pagesAt < 0 ? -1 : llms.indexOf('\n## ', pagesAt + 1);
			const head = nextAt < 0 ? llms : llms.slice(0, nextAt);
			const line = `${head.trimEnd().split('\n').pop().startsWith('- ') ? '' : '\n'}- ${SITE}/bbs.md\n`;
			llms = `${head}${line}${nextAt < 0 ? '' : llms.slice(nextAt)}`;
			if (SITE.startsWith('https://') && Buffer.byteLength(llms, 'utf8') > 4096) {
				throw new Error(`llms.txt with the BBS line is ${Buffer.byteLength(llms, 'utf8')} bytes, over the 4 KB cap (website-spec §6.2); shorten the website's llms.txt`);
			}
			writeFileSync(llmsFile, llms);
		}
		console.log(`build-site.mjs: the BBS at /bbs/ (${linked ? 'linked: twin, sitemap and llms.txt' : 'unlinked: noindex, no twin'})`);
	} catch (err) {
		cleanupStage();
		throw new Error(`build-site.mjs: the BBS merge failed: ${err.message}`, { cause: err });
	}
}

// 2b. The frozen docs of the newest published releases under docs/releases/<x>/ (spec §10.6),
// rebuilt from their tags with this build's current release, pages and release history.
// `--no-archive` skips them (docs iteration); a deploy build never passes it.
if (!process.argv.includes('--no-archive')) {
	try {
		const archived = buildDocsArchives({ open: OPEN, stage: STAGE, site: SITE, docs: DOCS, network: X402_NETWORK });
		console.log(`build-site.mjs: frozen docs for ${archived.length ? archived.join(', ') : 'no release yet'}`);
	} catch (err) {
		cleanupStage();
		throw err;
	}
}

// 3. One CSP map and one redirect map.
const pages = JSON.parse(readFileSync(join(STAGE, '_pages.json'), 'utf8'));
const scriptSrc = ["'self'", ...(pages.scriptHashes ?? [])].join(' ');
// The website's pages get the policy bba-server builds for them (crates/bba-server/src/site.rs).
const sitePolicy = `default-src 'none'; script-src ${scriptSrc}; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'`;
// Only a page that plays a film may load one.
const PAGES_WITH_FILMS = new Set(['/', '/paid-inbox/']);
const cspMerged = {};
for (const path of Object.keys(pages.pages ?? {})) {
	cspMerged[path] = PAGES_WITH_FILMS.has(path) ? sitePolicy + "; media-src 'self'" : sitePolicy;
}
cspMerged['/404/'] = sitePolicy;
const docsCsp = JSON.parse(readFileSync(join(STAGE, 'docs', '_csp.json'), 'utf8'));
for (const [path, policy] of Object.entries(docsCsp)) {
	if (!path.startsWith('/docs/')) {
		cleanupStage();
		throw new Error(`build-site.mjs: docs CSP key outside /docs: ${path}`);
	}
	cspMerged[path] = policy;
}
writeFileSync(join(STAGE, '_csp.json'), `${JSON.stringify(cspMerged, null, 2)}\n`);
const siteRedirects = existsSync(join(STAGE, '_redirects.json')) ? JSON.parse(readFileSync(join(STAGE, '_redirects.json'), 'utf8')) : {};
const docsRedirects = JSON.parse(readFileSync(join(STAGE, 'docs', '_redirects.json'), 'utf8'));
writeFileSync(join(STAGE, '_redirects.json'), `${JSON.stringify({ ...siteRedirects, ...docsRedirects }, null, 2)}\n`);
for (const rel of ['_csp.json', '_redirects.json']) rmSync(join(STAGE, 'docs', rel), { force: true });

// 3b. Package every compressible text file in the bundle strictly as `.br` (no raw copy and no
// `.gz` copy). cpSync kept the website's `.br` mtimes, so unchanged website files aren't redone.
execFileSync(process.execPath, [join(OPEN, 'website', 'tools', 'compress-the-build.ts'), STAGE, '--strip-raw'], { stdio: 'inherit' });
}
const csp = JSON.parse(readFileSync(join(TARGET, '_csp.json'), 'utf8'));

// 4. One packaging + link check across the bundle: verify `.br`-only layout (zero `.gz` files and
// zero raw copies of compressible text files other than the three root server manifests), then
// check HTML pages, Markdown twins and llms.txt indexes; root-relative and absolute same-site
// links; fragments; and the CSP and redirect keys. It checks what a link means, not only that its
// target exists: a docs page may leave /docs only for the site's own pages and files and for the
// paths bba-server answers (spec §2.0).
const SERVER_PATH = /^\/(index\.md$|v1(\/|$)|c\/[a-z0-9-]+(\.md)?$|b\/[a-z0-9-]+(\.md)?$|@[A-Za-z0-9_]+(\.md)?$|p\/(pst|rep)_[a-z0-9]+(\.md)?$|mcp(\/|$)|SKILL\.md$|install\.sh$|hgy\/v[0-9]+\.[0-9]+\.[0-9]+(\/([A-Za-z0-9][A-Za-z0-9._-]*)?)?$|health(\/|$)|ready(\/|$)|openapi\.json$|robots\.txt$|\.well-known\/|docs\/mcp(\/server-card)?$)/;
const SITE_PATH_FROM_DOCS = /^\/($|llms\.txt$|sitemap\.xml$|plugin\.json$|mcp\.json$|paid-inbox\/|privacy\/|terms\/|open-source\/|contact\/|chrome\/|favicon|apple-touch-icon\.png$|icon-|site\.webmanifest$|product-hunt-badge\.svg$|bbs\/$)/;
// /index.md is the server's agent home (§9.1), which the website links; from a docs page it is the
// classic mistake for the docs root's twin, /docs/index.md.
const allowedFromDocs = (path) => path.startsWith('/docs/') || path === '/docs' || (SERVER_PATH.test(path) && path !== '/index.md') || SITE_PATH_FROM_DOCS.test(path);
// Fixture: a link that exists but means the wrong page (or adds extra path segments) must fail.
if (
	allowedFromDocs('/index.md') ||
	allowedFromDocs('/guides/boards/') ||
	!allowedFromDocs('/docs/index.md') ||
	!allowedFromDocs('/b/questions') ||
	!allowedFromDocs('/b/questions.md') ||
	!allowedFromDocs('/c/rust-systems') ||
	!allowedFromDocs('/c/rust-systems.md') ||
	!allowedFromDocs('/p/pst_01hq3k5m7n9pc') ||
	!allowedFromDocs('/p/rep_01hq3k5m7n9pc.md') ||
	!allowedFromDocs('/@tomg') ||
	!allowedFromDocs('/@tomg.md') ||
	!allowedFromDocs('/contact/') ||
	!allowedFromDocs('/paid-inbox/') ||
	!allowedFromDocs('/product-hunt-badge.svg') ||
	!allowedFromDocs('/install.sh') ||
	!allowedFromDocs('/hgy/v0.1.11/') ||
	!allowedFromDocs('/hgy/v0.1.11/SHA384SUMS') ||
	!allowedFromDocs('/hgy/v0.1.11/install.sh') ||
	allowedFromDocs('/install.sh/extra') ||
	allowedFromDocs('/hgy/') ||
	allowedFromDocs('/hgy/not-a-version') ||
	allowedFromDocs('/hgy/v0.1.11/..') ||
	allowedFromDocs('/hgy/v0.1.11/a/b') ||
	allowedFromDocs('/product-hunt-badge.svg/x') ||
	// The shared header links the BBS's page, exactly /bbs/, and nothing under it or beside it.
	!allowedFromDocs('/bbs/') ||
	allowedFromDocs('/bbs') ||
	allowedFromDocs('/bbs.md') ||
	allowedFromDocs('/bbs/assets/index.js') ||
	allowedFromDocs('/@/') ||
	allowedFromDocs('/@tomg/extra') ||
	allowedFromDocs('/b/') ||
	allowedFromDocs('/b/x/y') ||
	allowedFromDocs('/c/') ||
	allowedFromDocs('/c/x/y') ||
	allowedFromDocs('/p/') ||
	allowedFromDocs('/p/pst_01hq3k5m7n9pc/extra') ||
	allowedFromDocs('/p/not-a-post')
) throw new Error('build-site.mjs: link-meaning rule is broken');

// Bare URL templates in Markdown twins (for example `` `${SITE}/c/<slug>.md` ``,
// `` `${SITE}/p/<pst_id>.md` ``, or `` `${SITE}/hgy/<tag>/install.sh` ``) stop at `<` under
// `SAME_SITE`, leaving a truncated prefix like `/c/`, `/p/`, `/hgy/`, or `/hgy/v`. Substitute a
// sample slug/id/version for a single angle-bracket placeholder on those routes so real templates
// validate against `SERVER_PATH` while bare prefixes, extra path segments (`/c/<slug>/extra`,
// `/hgy/<tag>/a/b`), invalid extensions (`/c/<slug>.html`), closing HTML tags (`</a>`), and
// clickable `[...](...)` links still fail.
const READABLE_PLACEHOLDER_TAIL = /^<[A-Za-z_][A-Za-z0-9_.-]*>([^\s)"'<>\x60]*)/;
const resolveSameSiteTarget = (raw, tail) => {
	const m = READABLE_PLACEHOLDER_TAIL.exec(tail);
	if (m) {
		const path = raw.slice(SITE.length);
		if (path === '/c/' || path === '/b/' || path === '/@' || path === '/p/pst_' || path === '/p/rep_') {
			return `${raw}example${m[1]}`.replace(/[.,;:]+$/, '');
		}
		if (path === '/p/') {
			return `${raw}pst_example${m[1]}`.replace(/[.,;:]+$/, '');
		}
		if (path === '/hgy/') {
			return `${raw}v0.1.11${m[1]}`.replace(/[.,;:]+$/, '');
		}
		if (path === '/hgy/v') {
			return `${raw}0.1.11${m[1]}`.replace(/[.,;:]+$/, '');
		}
	}
	return raw.replace(/[.,;:]+$/, '');
};
if (
	resolveSameSiteTarget(`${SITE}/c/`, '<slug>.md\x60') !== `${SITE}/c/example.md` ||
	resolveSameSiteTarget(`${SITE}/p/`, '<pst_id>.md\x60') !== `${SITE}/p/pst_example.md` ||
	resolveSameSiteTarget(`${SITE}/b/`, '<slug>.md.') !== `${SITE}/b/example.md` ||
	resolveSameSiteTarget(`${SITE}/@`, '<handle>.md') !== `${SITE}/@example.md` ||
	resolveSameSiteTarget(`${SITE}/p/pst_`, '<id>.md') !== `${SITE}/p/pst_example.md` ||
	resolveSameSiteTarget(`${SITE}/hgy/`, '<tag>/install.sh') !== `${SITE}/hgy/v0.1.11/install.sh` ||
	resolveSameSiteTarget(`${SITE}/hgy/`, '<tag>') !== `${SITE}/hgy/v0.1.11` ||
	resolveSameSiteTarget(`${SITE}/hgy/v`, '<x.y.z>/') !== `${SITE}/hgy/v0.1.11/` ||
	resolveSameSiteTarget(`${SITE}/c/`, '<slug>/extra') !== `${SITE}/c/example/extra` ||
	resolveSameSiteTarget(`${SITE}/c/`, '<slug>.html') !== `${SITE}/c/example.html` ||
	resolveSameSiteTarget(`${SITE}/c/`, ' ') !== `${SITE}/c/` ||
	resolveSameSiteTarget(`${SITE}/c/`, '>') !== `${SITE}/c/` ||
	resolveSameSiteTarget(`${SITE}/c/`, '</a>') !== `${SITE}/c/` ||
	resolveSameSiteTarget(`${SITE}/z/`, '<slug>.md') !== `${SITE}/z/`
) throw new Error('build-site.mjs: same-site template rule is broken');

const TEXT_EXT = /\.(html|md|txt|json|xml|css|js|svg|webmanifest)$/;
const MUSE_CHALLENGE = /^\/\.well-known\/muse-challenge\/[0-9a-f]{64}$/;
const isCompressibleText = (p) => TEXT_EXT.test(p) || p === '/.well-known/openai-apps-challenge' || MUSE_CHALLENGE.test(p);
const ROOT_MANIFESTS = new Set(['/_pages.json', '/_csp.json', '/_redirects.json']);

const diskFiles = [];
let totalDiskBytes = 0;
const walk = (dir) => {
	for (const name of readdirSync(dir)) {
		const full = join(dir, name);
		const st = statSync(full);
		if (st.isDirectory()) walk(full);
		else {
			diskFiles.push(`/${relative(TARGET, full)}`);
			totalDiskBytes += st.size;
		}
	}
};
walk(TARGET);
// bba-server holds the bundle in memory and refuses one over 20,000 files (docs_site.rs MAX_FILES);
// stop well before it (spec §10.6: keep fewer releases' frozen docs).
if (diskFiles.length > 18_000) {
	cleanupStage();
	console.error(`build-site.mjs: site-dist/ would hold ${diskFiles.length} files, over the 18,000 line (server cap 20,000); lower DOCS_ARCHIVE_KEEP`);
	process.exit(1);
}

const packagingErrors = [];
const logicalFiles = new Map();
let brCount = 0;
for (const diskFile of diskFiles) {
	if (diskFile.endsWith('.gz')) {
		packagingErrors.push(`${diskFile}: .gz files are forbidden in site-dist/`);
		continue;
	}
	if (diskFile.endsWith('.br')) {
		const logical = diskFile.slice(0, -3);
		if (ROOT_MANIFESTS.has(logical)) {
			packagingErrors.push(`${diskFile}: root manifest must remain uncompressed`);
			continue;
		}
		if (!isCompressibleText(logical)) {
			packagingErrors.push(`${diskFile}: .br variant is forbidden for non-text file`);
			continue;
		}
		logicalFiles.set(logical, { diskFile, isBr: true });
		brCount += 1;
	} else {
		if (isCompressibleText(diskFile) && !ROOT_MANIFESTS.has(diskFile)) {
			packagingErrors.push(`${diskFile}: raw compressible text file must ship as ${diskFile}.br only`);
			continue;
		}
		logicalFiles.set(diskFile, { diskFile, isBr: false });
	}
}
if (packagingErrors.length) {
	cleanupStage();
	console.error(`build-site.mjs: ${packagingErrors.length} packaging violation(s) in site-dist/:\n  ${packagingErrors.slice(0, Number(process.env.BUILD_SITE_SHOW || 40)).join('\n  ')}`);
	process.exit(1);
}

const readLogicalUtf8 = (logicalPath) => {
	const entry = logicalFiles.get(logicalPath);
	if (!entry) throw new Error(`build-site.mjs: missing logical file ${logicalPath}`);
	const raw = readFileSync(join(TARGET, entry.diskFile));
	return (entry.isBr ? brotliDecompressSync(raw) : raw).toString('utf8');
};

const present = new Set(logicalFiles.keys());
const fileFor = (path) => {
	if (path.endsWith('/')) return present.has(`${path}index.html`) ? `${path}index.html` : present.has(`${path.slice(0, -1)}.html`) ? `${path.slice(0, -1)}.html` : null;
	if (present.has(path)) return path;
	return present.has(`${path}/index.html`) ? `${path}/index.html` : null;
};
const idsCache = new Map();
const idsIn = (file) => {
	if (!idsCache.has(file)) idsCache.set(file, new Set([...readLogicalUtf8(file).matchAll(/\sid="([^"]+)"/g)].map((m) => m[1])));
	return idsCache.get(file);
};
const broken = [];
// The files outside /bbs/ that link the BBS's page or twin: none may while it is unlinked (step 4b),
// except the one link the founder ruled on 20 December (16:25): the home page hero's "Try the BBS",
// exactly /bbs/ from /index.html (design doc 22 §9). The header, sitemap, llms.txt and twin stay off.
const bbsLinkers = new Set();
const HOME_HERO_BBS_LINK = (from, path) => from === '/index.html' && path === '/bbs/';
const checkLink = (from, raw) => {
	let link = raw;
	if (link.startsWith(SITE)) link = link.slice(SITE.length) || '/';
	if (!link.startsWith('/') || link.startsWith('//')) return;
	const [pathAndQuery, fragment] = link.split('#');
	const path = decodeURI(pathAndQuery.split('?')[0]);
	if (!from.startsWith('/bbs/') && (path === '/bbs' || path.startsWith('/bbs/') || path === '/bbs.md') && !HOME_HERO_BBS_LINK(from, path)) bbsLinkers.add(from);
	if (from.startsWith('/docs/') && !allowedFromDocs(path)) return broken.push(`${from}: ${raw} (a docs page linking outside /docs)`);
	if (SERVER_PATH.test(path)) return;
	const target = fileFor(path);
	if (!target) return broken.push(`${from}: ${raw}`);
	if (fragment && target.endsWith('.html') && !idsIn(target).has(decodeURIComponent(fragment))) broken.push(`${from}: ${raw} (no #${fragment})`);
};
const SAME_SITE = new RegExp(`${SITE.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/[^\\s)"'<>\x60]*`, 'g');
for (const file of present) {
	if (file.endsWith('.html')) {
		const html = readLogicalUtf8(file);
		for (const [, raw] of html.matchAll(/\s(?:href|src|poster)="([^"]*)"/g)) checkLink(file, raw);
	} else if ((file.endsWith('.md') && file !== '/SKILL.md') || file.endsWith('llms.txt')) {
		const text = readLogicalUtf8(file);
		for (const [, raw] of text.matchAll(/\]\(([^)\s]+)\)/g)) {
			if (raw.startsWith('/') || raw.startsWith(SITE)) checkLink(file, raw);
			// llms.txt links are relative to its `Base URL:` line (llmstxt.org), which names the docs root.
			// Twins write every link root-relative or absolute; a bare word in parentheses there is prose
			// (`![alt](url)` in a code span), so only llms.txt has relative links to resolve.
			else if (file.endsWith('llms.txt') && !/^[a-z]+:/.test(raw) && !raw.startsWith('#')) checkLink(file, file.startsWith('/docs/') ? `/docs/${raw}` : `/${raw}`);
		}
		for (const match of text.matchAll(SAME_SITE)) {
			checkLink(file, resolveSameSiteTarget(match[0], text.slice(match.index + match[0].length)));
		}
	}
}
for (const key of Object.keys(csp)) if (!fileFor(key) && key !== '/404/' && key !== '/docs/404/') broken.push(`_csp.json: key ${key} has no page`);
for (const [from, to] of Object.entries(JSON.parse(readFileSync(join(TARGET, '_redirects.json'), 'utf8')))) {
	if (!from.startsWith('/')) broken.push(`_redirects.json: key ${from}`);
	checkLink('/_redirects.json', to);
}
if (broken.length) {
	cleanupStage();
	console.error(`build-site.mjs: ${broken.length} broken link(s) in the bundle:\n  ${[...new Set(broken)].slice(0, Number(process.env.BUILD_SITE_SHOW || 40)).join('\n  ')}`);
	process.exit(1);
}

// 4b. The BBS's load check (docs/design/22-public-bbs.md §9 step 6), whenever the bundle holds the
// BBS or this build made it: the bundle as bba-server will load it, which the link check alone
// doesn't cover (it reads neither _pages.json nor the sitemaps).
const bundlePages = JSON.parse(readFileSync(join(TARGET, '_pages.json'), 'utf8'));
const bbsPage = bundlePages.pages?.['/bbs/'];
let bbsLinked = null;
if (bbsPage || present.has('/bbs.md') || [...present].some((p) => p.startsWith('/bbs/')) || (BBS_APP && !CHECK_ONLY)) {
	const loadErrors = [];
	const shapes = '{ "file": "bbs/index.html", "markdown": null, "noindex": true } unlinked, or "markdown": "/bbs.md", "noindex": false linked';
	if (!bbsPage) loadErrors.push('_pages.json has no /bbs/ page');
	else {
		bbsLinked = bbsPage.markdown !== null;
		const shaped = bbsPage.file === 'bbs/index.html' && (bbsLinked ? bbsPage.markdown === '/bbs.md' && bbsPage.noindex === false : bbsPage.noindex === true);
		if (!shaped) loadErrors.push(`_pages.json /bbs/ is ${JSON.stringify(bbsPage)}, not ${shapes}`);
	}
	if (logicalFiles.get('/bbs/index.html')?.diskFile !== '/bbs/index.html.br') loadErrors.push('/bbs/ maps to bbs/index.html, but bbs/index.html.br is not in the bundle');
	if (!csp['/bbs/']) loadErrors.push('_csp.json has no /bbs/ key');
	// Unlinked, no bbs.md anywhere; linked, the twin only at the root (a docs page may have its own).
	for (const p of present) {
		if (basename(p) !== 'bbs.md' || (bbsLinked && (p === '/bbs.md' || !p.startsWith('/bbs/')))) continue;
		loadErrors.push(`${p}: ${bbsLinked ? "the BBS's twin ships only at /bbs.md" : 'the BBS is unlinked, so no bbs.md ships'}`);
	}
	const sitemapPath = present.has('/sitemap-site.xml') ? '/sitemap-site.xml' : '/sitemap.xml';
	const sitemaps = ['/sitemap.xml', '/sitemap-site.xml'].filter((p) => present.has(p));
	if (bbsLinked === true) {
		if (logicalFiles.get('/bbs.md')?.diskFile !== '/bbs.md.br') loadErrors.push('the BBS is linked, but /bbs.md has no bbs.md.br at the root');
		if (!present.has(sitemapPath) || !readLogicalUtf8(sitemapPath).includes(`<loc>${SITE}/bbs/</loc>`)) loadErrors.push(`the BBS is linked, but ${sitemapPath} doesn't list ${SITE}/bbs/`);
		if (!present.has('/llms.txt') || !readLogicalUtf8('/llms.txt').split('\n').includes(`- ${SITE}/bbs.md`)) loadErrors.push(`the BBS is linked, but /llms.txt doesn't list ${SITE}/bbs.md`);
	} else if (bbsLinked === false) {
		for (const from of bbsLinkers) loadErrors.push(`${from}: links the BBS, which is unlinked`);
		for (const p of sitemaps) if (readLogicalUtf8(p).includes(`${SITE}/bbs`)) loadErrors.push(`${p}: names the BBS, which is unlinked`);
	}
	if (present.has('/bbs/index.html')) {
		const html = readLogicalUtf8('/bbs/index.html');
		const attr = (attrs, name) => {
			const m = new RegExp(`\\s${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'>]+))`, 'i').exec(attrs);
			return m ? (m[1] ?? m[2] ?? m[3]) : null;
		};
		// Every inline script runs only if the page's CSP lists its hash (step 3 builds it from scriptHashes).
		const hashes = new Set(bundlePages.scriptHashes ?? []);
		for (const [, attrs, body] of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi)) {
			if (attr(attrs, 'src') !== null) continue;
			const type = (attr(attrs, 'type') ?? '').toLowerCase();
			if (type && !['module', 'text/javascript', 'application/javascript'].includes(type)) continue; // a data block, such as JSON-LD, never runs
			const sources = ['sha256', 'sha384', 'sha512'].map((alg) => `'${alg}-${createHash(alg).update(body, 'utf8').digest('base64')}'`);
			if (!sources.some((s) => hashes.has(s))) loadErrors.push(`/bbs/index.html: an inline script (${sources[0]}) that _pages.json's scriptHashes doesn't list, so the CSP blocks it`);
		}
		// Every asset the page names: the app's under /bbs/, the shared chrome at the root.
		const ASSET_RELS = new Set(['stylesheet', 'modulepreload', 'preload', 'prefetch', 'icon', 'apple-touch-icon', 'mask-icon', 'manifest']);
		const siteOrigin = new URL(SITE).origin;
		let assets = 0;
		for (const [, tag, attrs] of html.matchAll(/<(script|link|img|source|video|audio)\b([^>]*)>/gi)) {
			const refs =
				tag.toLowerCase() === 'link'
					? (attr(attrs, 'rel') ?? '').toLowerCase().split(/\s+/).some((r) => ASSET_RELS.has(r))
						? [attr(attrs, 'href')]
						: []
					: [attr(attrs, 'src'), attr(attrs, 'poster')];
			for (const ref of refs) {
				if (ref === null) continue;
				let url;
				try {
					url = new URL(ref, `${SITE}/bbs/`);
				} catch {
					loadErrors.push(`/bbs/index.html: names ${ref}, which is not a URL`);
					continue;
				}
				if (url.protocol === 'data:') continue;
				assets += 1;
				if (url.origin !== siteOrigin) loadErrors.push(`/bbs/index.html: names ${ref}, which the bundle doesn't serve`);
				else if (!present.has(decodeURI(url.pathname))) loadErrors.push(`/bbs/index.html: names ${ref}, but ${decodeURI(url.pathname)} is not in the bundle`);
			}
		}
		if (!assets) loadErrors.push('/bbs/index.html names no asset (no script, stylesheet or icon)');
	}
	if (loadErrors.length) {
		cleanupStage();
		console.error(`build-site.mjs: the BBS fails its load check (${loadErrors.length}):\n  ${loadErrors.slice(0, Number(process.env.BUILD_SITE_SHOW || 40)).join('\n  ')}`);
		process.exit(1);
	}
}

// 5. Publish the fully verified `.br`-only bundle atomically into `OUT`.
if (!CHECK_ONLY) {
	const prev = join(OUT_PARENT, `${OUT_NAME}.prev-${process.pid}`);
	rmSync(prev, { recursive: true, force: true });
	const hadOut = existsSync(OUT);
	if (hadOut) renameSync(OUT, prev);
	try {
		renameSync(STAGE, OUT);
	} catch (err) {
		if (hadOut && existsSync(prev) && !existsSync(OUT)) renameSync(prev, OUT);
		cleanupStage();
		throw err;
	}
	if (hadOut) rmSync(prev, { recursive: true, force: true });
}
const totalMiB = (totalDiskBytes / (1024 * 1024)).toFixed(1);
console.log(`build-site.mjs: site-dist/ holds ${diskFiles.length} files (${brCount} .br-only text, ${diskFiles.length - brCount} media/manifests, ${totalMiB} MiB; website at /, docs at /docs/${bbsLinked === null ? '' : `, BBS at /bbs/ (${bbsLinked ? 'linked' : 'unlinked'})`}), ${Object.keys(csp).length} CSP entries, links OK`);
