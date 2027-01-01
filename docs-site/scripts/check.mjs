// Site quality gates (spec §11, site checks). Runs after astro build + agent-layer.mjs.
// Fails (exit 1) on any violation; prints warnings for soft budgets.
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { API_ORIGIN, DOCS_BASE, DOCS_ORIGIN, EXPLAINERS, IS_LOCAL_BUILD, IS_LOOPBACK_BUILD, PRIVATE_PAGES_ALLOWED, PRIVATE_PREFIX, PRODUCTION_API_ORIGIN, PRODUCTION_DOCS_ORIGIN, TOKENS, X402_NETWORK, X402_NETWORK_NAME, indexDirective, privatePages, twinPathOf, withBase } from '../site.config.mjs';
import { ARCHIVE_RELEASE, BASELINE, CHANGELOG_RELEASES, CURRENT_DOCS_ORIGIN, CLI_VERSION, PILL_TEXT, RELEASES, SERVER_VERSION, VERSIONS_JSON, compareVersions, coversLine, needsSummary, releaseAnchor, withVersionPill } from '../site.config.mjs';
import { CONTENT_DIR, DIST_DIR, NAV_FILE, ROOT, flattenNav, listFiles, loadNav, sourceFileOf, splitFrontmatter } from './lib.mjs';
import { buildSidebarAsset, firstLeafOf, flattenSidebarTree } from '../src/sidebar.mjs';
import { drawTheFooter, drawTheHeader } from '../../design-system/chrome/draw-the-chrome.ts';

/** The header and footer every docs page must carry, byte for byte (Header.astro, Footer.astro). */
const CHROME_NAV = JSON.parse(readFileSync(new URL('../../design-system/chrome/site-nav.json', import.meta.url), 'utf8'));
// With the docs' version pill (spec §10.2), drawn for the page's own path.
const SHARED_HEADER_OF = (pagePath) => withVersionPill(drawTheHeader(CHROME_NAV, { site: API_ORIGIN, docs: DOCS_ORIGIN }, 'docs', { menu: 'starlight', current: 'docs:/' }), pagePath);
const SHARED_FOOTER = drawTheFooter(CHROME_NAV, { site: API_ORIGIN, docs: DOCS_ORIGIN }, 'docs');

const errors = [];
const warnings = [];
const fail = (msg) => errors.push(msg);

const nav = loadNav();
const pages = flattenNav(nav);
const navPaths = pages.map((p) => p.path);
const sidebarLoaderSource = readFileSync(join(ROOT, 'src', 'sidebar-loader.js'), 'utf8');
const expectedSidebar = buildSidebarAsset({
	nav,
	explainers: [...EXPLAINERS, ...privatePages()],
	base: DOCS_BASE,
	loaderSource: sidebarLoaderSource,
});
const topSectionLandings = expectedSidebar.tree.map((section) => firstLeafOf(section.items)?.href).filter(Boolean);
const MAX_MINIMAL_SIDEBAR_BYTES = 16_384;

const htmlFileOf = (pagePath) => join(DIST_DIR, pagePath, 'index.html');
const readIf = (file) => (existsSync(file) ? readFileSync(file, 'utf8') : null);

const MAX_PAGE_CHARS = 50_000;
// Above this, a page gets its own warning so it is split before it reaches the cap.
const NEAR_MAX_PAGE_CHARS = 45_000;
const MAX_LLMS_CHARS = 50_000;
const ROOT_LLMS_TARGET = 15_000;
const REFERENCE_KINDS = new Set(['endpoint', 'cli-command', 'mcp-tool', 'error', 'schema']);

// 0. Every agent-app page tells the agent, in the same words, which message to send its owner before it installs anything.
//    Two apps have their own place for the note in step 5: Claude Code loads only `CLAUDE.md` automatically, and Hermes
//    waits for a person to approve every write to `AGENTS.md` or `CLAUDE.md`, but not to its own memory.
{
	const start = '**On the first run, send your owner this message';
	const end = 'for example in your standing instructions.';
	const genericNotePlace = "in your app's own memory if it has one, or else in a file that the session reads at the start, such as `AGENTS.md` or `CLAUDE.md`:";
	const ownNotePlaces = {
		'claude-code': 'in `CLAUDE.md`:',
		'hermes-agent': 'in Hermes memory and not in `AGENTS.md` or `CLAUDE.md`, where Hermes waits for a person to approve the write:',
	};
	const blockOf = (app) => {
		const text = readFileSync(join(CONTENT_DIR, 'start', 'agent-apps', `${app}.md`), 'utf8');
		const from = text.indexOf(start);
		const to = text.indexOf(end, from);
		// Claude Code has the block inside a numbered list, so its lines are indented.
		return from < 0 || to < 0 ? null : text.slice(from, to + end.length).replace(/\n +/g, '\n');
	};
	const apps = ['openclaw', 'hermes-agent', 'grok-bot', 'meta-muse', 'chatgpt-dots', 'claude-duet', 'claude-code', 'codex'];
	const expected = blockOf(apps[0]);
	for (const app of apps) {
		const block = blockOf(app);
		const want = ownNotePlaces[app] && expected ? expected.replace(genericNotePlace, ownNotePlaces[app]) : expected;
		if (!block) fail(`/start/agent-apps/${app}/: missing the block "send your owner this message"`);
		else if (block !== want) fail(`/start/agent-apps/${app}/: the block "send your owner this message" differs from the one in ${apps[0]}.md`);
	}
}

// 1. Content restrictions (spec §5.6) and required front matter (spec §4).
for (const file of listFiles(CONTENT_DIR)) {
	if (!file.endsWith('.md')) fail(`content file is not plain Markdown (.md only): ${file}`);
}
for (const page of pages) {
	const source = sourceFileOf(page.path);
	const { data, body } = splitFrontmatter(readFileSync(source, 'utf8'));
	if (!data.title) fail(`${page.path}: missing front matter title`);
	else if (data.title.length > 60) fail(`${page.path}: title longer than 60 chars`);
	if (!data.description) fail(`${page.path}: missing front matter description`);
	else if (data.description.length > 160) fail(`${page.path}: description longer than 160 chars`);
	if (!data.kind) fail(`${page.path}: missing front matter kind`);
	if (REFERENCE_KINDS.has(data.kind) && (!data.status || !data.since)) fail(`${page.path}: reference page needs status and since`);
	if (page.path.startsWith('/start/agent-apps/') && page.path !== '/start/agent-apps/') {
		if (!['yes', 'partly', 'no'].includes(data.tested)) {
			fail(`${page.path}: agent-app page needs front matter \`tested: yes | partly | no\``);
		} else if ((data.tested === 'yes' || data.tested === 'partly') && (!data.tested_on || !data.tested_with)) {
			fail(`${page.path}: tested=${data.tested} page needs tested_on and tested_with`);
		}
	}
	if (/<(Tabs|TabItem|details|summary)\b/i.test(body)) fail(`${page.path}: tabs/accordion markup hides content from agents`);
	// Reject MDX import/export statements everywhere, while narrowly permitting genuine POSIX
	// shell variable exports (`export VAR=...`) inside fenced code examples.
	{
		let inFence = false;
		let hasMdxImportExport = false;
		for (const line of body.split(/\r?\n/)) {
			if (/^\s*```/.test(line)) {
				inFence = !inFence;
				continue;
			}
			if (/^\s*(import|export)\s/.test(line)) {
				if (inFence && /^\s*export\s+[A-Za-z_][A-Za-z0-9_]*=/.test(line)) continue;
				hasMdxImportExport = true;
				break;
			}
		}
		if (hasMdxImportExport) fail(`${page.path}: MDX import/export in content`);
	}
	const prose = body.replace(/```[\s\S]*?```/g, '').replace(/`[^`\n]*`/g, '');
	if (/!\[[^\]]*\]\(/.test(prose)) fail(`${page.path}: image embed (pure-text docs)`);
	if (/^# /m.test(prose)) fail(`${page.path}: body must not repeat the H1 (title comes from front matter)`);
}

// Verify the visually hidden Markdown twin note emitted by SkipLink.astro (§5).
const expectedSkipNote = (pagePath) =>
	`<p class="bba-visually-hidden">Agents: this page as Markdown: ${DOCS_ORIGIN}${twinPathOf(pagePath)} · Full docs index: ${DOCS_ORIGIN}/llms.txt</p>`;

// 2. Every nav page has HTML + twin; directive present in both; twin size budget.
for (const pagePath of navPaths) {
	const html = readIf(htmlFileOf(pagePath));
	if (!html) {
		fail(`${pagePath}: no built HTML`);
		continue;
	}
	const twin = readIf(join(DIST_DIR, twinPathOf(pagePath)));
	if (!twin) fail(`${pagePath}: no Markdown twin at ${twinPathOf(pagePath)}`);
	else {
		if (!twin.includes(indexDirective(pagePath))) fail(`${pagePath}: twin missing the index directive`);
		if (!twin.includes(`endpoint: "${API_ORIGIN}/.well-known/search?q={query}"`)) fail(`${pagePath}: twin missing agent.endpoint=${API_ORIGIN}/.well-known/search?q={query}`);
		// The budget counts the page's Markdown, not its YAML front matter (canonical, agent: block);
		// for a frozen release archive, also normalize the longer `/releases/<x>` base and exclude
		// the injected `Older release:` banner so a release that fit when current still builds later.
		let twinBody = twin.replace(/^---\n[\s\S]*?\n---\n/, '');
		if (ARCHIVE_RELEASE) {
			twinBody = twinBody.replace(/^> Older release:[^\n]*\n/gm, '').split(DOCS_ORIGIN).join(CURRENT_DOCS_ORIGIN);
		}
		const size = twinBody.length;
		if (size > MAX_PAGE_CHARS) fail(`${pagePath}: twin is ${size} chars (max ${MAX_PAGE_CHARS})`);
		else if (size > NEAR_MAX_PAGE_CHARS)
			warnings.push(`${pagePath}: twin is ${size} chars, close to the ${MAX_PAGE_CHARS} cap; split the page before it fails the build`);
		else if (size > 20_000) warnings.push(`${pagePath}: twin is ${size} chars (target 5–20K)`);
	}
	if (!html.includes('class="bba-index-directive"')) fail(`${pagePath}: HTML missing the index directive`);
	if (!html.includes(expectedSkipNote(pagePath))) fail(`${pagePath}: HTML missing visually hidden Markdown twin note`);
	// The shared header (docs/website-spec.md §5), with the one light/dark switch, exactly as drawn.
	if (!html.includes(SHARED_HEADER_OF(pagePath))) fail(`${pagePath}: HTML missing the shared header as draw-the-chrome.ts draws it`);
	if (!html.includes(SHARED_FOOTER)) fail(`${pagePath}: HTML missing the shared footer as draw-the-chrome.ts draws it`);
	if (!html.includes(`rel="alternate" type="text/markdown" href="${withBase(twinPathOf(pagePath))}"`)) fail(`${pagePath}: HTML missing <link rel=alternate type=text/markdown>`);
	if (!html.includes(`rel="describedby" href="${withBase('/llms.txt')}"`)) fail(`${pagePath}: HTML missing <link rel="describedby" href="${withBase('/llms.txt')}">`);
	if (!html.includes('property="og:site_name" content="Hyperground"')) fail(`${pagePath}: HTML missing og:site_name="Hyperground"`);
	if (!html.includes('property="og:locale" content="en_US"')) fail(`${pagePath}: HTML missing og:locale="en_US"`);
	if (!/<meta\s+name="description"\s+content="[^"]+"\s*\/?>/.test(html)) fail(`${pagePath}: HTML missing non-empty <meta name="description">`);
	if (!/<meta\s+property="og:description"\s+content="[^"]+"\s*\/?>/.test(html)) fail(`${pagePath}: HTML missing non-empty og:description`);
	if (!/<meta\s+name="twitter:description"\s+content="[^"]+"\s*\/?>/.test(html)) fail(`${pagePath}: HTML missing non-empty twitter:description`);
	if (!html.includes(`<meta name="agent:endpoint" content="${API_ORIGIN}/.well-known/search?q={query}" />`)) fail(`${pagePath}: HTML missing agent:endpoint=${API_ORIGIN}/.well-known/search?q={query}`);
	if (!html.includes('<script src="/chrome/webmcp.js" defer></script>')) fail(`${pagePath}: HTML missing /chrome/webmcp.js`);

	// 3. Shared sidebar contract (spec §3.2): each page's raw HTML stays compact with a minimal
	//    no-JS section nav (every top-level section, aria-current="page" on the current page, and
	//    a link to the static full index `/docs/all/`), points at the shared fingerprinted
	//    `_astro/sidebar.<hash>.json` + `_astro/sidebar-loader.<hash>.js`, and places `<main>`
	//    before `<nav aria-label="Main">` in DOM order so raw-HTML readers reach content first.
	const sidebarMatch = /<nav[^>]*aria-label="Main"[^>]*>([\s\S]*?)<\/nav>/.exec(html);
	const sidebar = sidebarMatch?.[1] ?? '';
	const links = new Set([...sidebar.matchAll(/<a[^>]*\shref="([^"]+)"/g)].map((m) => m[1]));
	const missingSections = topSectionLandings.filter((href) => !links.has(href));
	if (missingSections.length) fail(`${pagePath}: minimal sidebar missing section landing link(s): ${missingSections.join(', ')}`);
	if (!links.has(withBase(pagePath))) fail(`${pagePath}: minimal sidebar missing link to current page ${withBase(pagePath)}`);
	if (!new RegExp(`<a[^>]*href="${withBase(pagePath).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"[^>]*aria-current="page"`).test(sidebar)) {
		fail(`${pagePath}: minimal sidebar missing aria-current="page" on current page`);
	}
	if (!links.has(withBase('/all/'))) fail(`${pagePath}: minimal sidebar missing link to full index ${withBase('/all/')}`);
	if (!sidebar.includes(`data-sidebar-src="${expectedSidebar.jsonUrl}"`) || !sidebar.includes(`data-hash="${expectedSidebar.hash}"`)) {
		fail(`${pagePath}: sidebar missing data-sidebar-src="${expectedSidebar.jsonUrl}" or data-hash="${expectedSidebar.hash}"`);
	}
	if (!html.includes(`rel="preload" as="fetch" href="${expectedSidebar.jsonUrl}"`)) {
		fail(`${pagePath}: HTML missing preload for shared sidebar asset ${expectedSidebar.jsonUrl}`);
	}
	if (!html.includes(`<script src="${expectedSidebar.scriptUrl}" defer></script>`)) {
		fail(`${pagePath}: HTML missing shared sidebar loader ${expectedSidebar.scriptUrl}`);
	}
	const sidebarBytes = Buffer.byteLength(sidebar, 'utf8');
	if (sidebarBytes > MAX_MINIMAL_SIDEBAR_BYTES) {
		fail(`${pagePath}: minimal sidebar is ${sidebarBytes} bytes (max ${MAX_MINIMAL_SIDEBAR_BYTES}; full sidebar must not be duplicated into every page)`);
	}
	const mainIdx = html.search(/<main\b/);
	if (sidebarMatch && (mainIdx === -1 || mainIdx > sidebarMatch.index)) {
		fail(`${pagePath}: <main> must appear before the sidebar <nav aria-label="Main"> in DOM order`);
	}
}

// 3b. Shared sidebar asset (`_astro/sidebar.<hash>.json`), loader script, and single static
//     full-index page (`/docs/all/`): exact sidebar order and complete no-JS accessibility.
const sidebarJsonFile = join(DIST_DIR, expectedSidebar.jsonRelPath);
const sidebarJsonRaw = readIf(sidebarJsonFile);
if (!sidebarJsonRaw) {
	fail(`missing shared sidebar asset /${expectedSidebar.jsonRelPath}`);
} else {
	if ((!PRIVATE_PAGES_ALLOWED() || process.env.BBA_DOCS_PRIVATE === '0') && sidebarJsonRaw.includes(PRIVATE_PREFIX)) {
		fail(`/${expectedSidebar.jsonRelPath}: contains private path in a public/private-disabled build`);
	}
	try {
		const parsed = JSON.parse(sidebarJsonRaw);
		if (parsed.hash !== expectedSidebar.hash) {
			fail(`/${expectedSidebar.jsonRelPath}: hash mismatch (got ${parsed.hash}, expected ${expectedSidebar.hash})`);
		}
		const flatHrefs = flattenSidebarTree(parsed.items ?? []).map((item) => item.href);
		const expectedFullHrefs = flattenSidebarTree(expectedSidebar.tree).map((item) => item.href);
		if (flatHrefs.length !== expectedFullHrefs.length || flatHrefs.some((href, i) => href !== expectedFullHrefs[i])) {
			fail(`/${expectedSidebar.jsonRelPath}: sidebar entries differ from generated/nav.json + Explainers order`);
		}
		for (const p of navPaths) {
			if (!flatHrefs.includes(withBase(p))) fail(`/${expectedSidebar.jsonRelPath}: missing nav page ${p}`);
		}
	} catch (err) {
		fail(`/${expectedSidebar.jsonRelPath}: invalid JSON (${err.message})`);
	}
}
const sidebarScriptRaw = readIf(join(DIST_DIR, expectedSidebar.scriptRelPath));
if (!sidebarScriptRaw) {
	fail(`missing shared sidebar loader /${expectedSidebar.scriptRelPath}`);
} else {
	if (/\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\s*\()/.test(sidebarScriptRaw)) {
		fail(`/${expectedSidebar.scriptRelPath}: uses forbidden dangerous DOM sink`);
	}
	if (sidebarScriptRaw.includes('hyperground.net')) {
		fail(`/${expectedSidebar.scriptRelPath}: hardcodes production domain`);
	}
}
const extraSidebarAssets = listFiles(join(DIST_DIR, '_astro')).filter(
	(f) =>
		(/^sidebar\.[0-9a-f]+\.json$/.test(f) && f !== expectedSidebar.jsonFilename) ||
		(/^sidebar-loader\.[0-9a-f]+\.js$/.test(f) && f !== expectedSidebar.scriptFilename),
);
if (extraSidebarAssets.length) {
	fail(`stale sidebar asset(s) in dist/_astro/: ${extraSidebarAssets.join(', ')}`);
}

// 4. Internal links and anchors resolve (HTML and twins).
const idsCache = new Map();
const idsOf = (pagePath) => {
	if (!idsCache.has(pagePath)) {
		const html = readIf(htmlFileOf(pagePath)) ?? '';
		idsCache.set(pagePath, new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1])));
	}
	return idsCache.get(pagePath);
};
const distFiles = new Set(listFiles(DIST_DIR).map((f) => `/${f}`));
const resolves = (href, fromPage) => {
	// Under /docs (spec §2.0) the docs' own links carry the base; a root link outside it is the
	// website's, which the site bundle's link check covers (open/scripts/build-site.mjs).
	if (DOCS_BASE && href.startsWith('/')) {
		if (href === DOCS_BASE || href.startsWith(`${DOCS_BASE}/`) || href.startsWith(`${DOCS_BASE}#`)) href = href.slice(DOCS_BASE.length) || '/';
		else return true;
	}
	const [pathPart, anchor] = href.split('#');
	const target = pathPart === '' ? fromPage : pathPart;
	if (target.endsWith('/')) {
		if (!existsSync(htmlFileOf(target))) return false;
		return !anchor || idsOf(target).has(decodeURIComponent(anchor));
	}
	if (target.endsWith('.md')) {
		if (!distFiles.has(target)) return false;
		if (!anchor) return true;
		const page = target === '/index.md' ? '/' : `${target.slice(0, -3)}/`;
		return idsOf(page).has(decodeURIComponent(anchor));
	}
	return distFiles.has(target);
};
for (const pagePath of navPaths) {
	const html = readIf(htmlFileOf(pagePath)) ?? '';
	for (const [, href] of html.matchAll(/\shref="(\/[^"]*|#[^"]*)"/g)) {
		if (href.startsWith('/_astro/') || href.startsWith('/favicon')) continue;
		if (!resolves(href, pagePath)) fail(`${pagePath}: broken internal link in HTML: ${href}`);
	}
	const twin = readIf(join(DIST_DIR, twinPathOf(pagePath))) ?? '';
	const twinNoFences = twin.replace(/```[\s\S]*?```/g, '');
	for (const [, href] of twinNoFences.matchAll(/\]\((\/[^)\s]*)\)/g)) {
		fail(`${pagePath}: root-relative link in twin (must be absolute HTTP(S)): ${href}`);
	}
	for (const [, href] of twin.matchAll(new RegExp(`\\]\\((${DOCS_ORIGIN.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/[^)\\s]*)\\)`, 'g'))) {
		// The releases' frozen docs join the bundle in build-site.mjs, whose link check covers them.
		if (href.startsWith(`${DOCS_ORIGIN}/releases/`)) continue;
		if (!resolves(withBase(href.slice(DOCS_ORIGIN.length)), pagePath)) fail(`${pagePath}: broken absolute docs link in twin: ${href}`);
	}
}

// 5. llms.txt budgets and link integrity (all links must be absolute HTTP(S) URLs).
for (const file of [...distFiles].filter((f) => f.endsWith('llms.txt'))) {
	const text = readFileSync(join(DIST_DIR, file), 'utf8');
	// A release's frozen docs carry the same index under a longer base (/docs/releases/<x>); measure
	// it as the release's own current index was measured.
	const measured = ARCHIVE_RELEASE ? text.split(DOCS_ORIGIN).join(CURRENT_DOCS_ORIGIN).length : text.length;
	if (measured > MAX_LLMS_CHARS) fail(`${file}: ${measured} chars (max ${MAX_LLMS_CHARS})`);
	if (file === '/llms.txt' && text.length > ROOT_LLMS_TARGET) warnings.push(`/llms.txt: ${text.length} chars (target ≤ ${ROOT_LLMS_TARGET})`);
	for (const [, href] of text.matchAll(/\]\(([^)\s]+)\)/g)) {
		if (!/^https?:\/\//.test(href)) {
			fail(`${file}: non-absolute link ${href} (must be absolute HTTP(S) URL)`);
			continue;
		}
		if (!href.startsWith(DOCS_ORIGIN) || href.startsWith(`${DOCS_ORIGIN}/releases/`)) continue;
		const abs = href.slice(DOCS_ORIGIN.length);
		if (!distFiles.has(abs)) fail(`${file}: broken link ${href}`);
	}
	// Agent-app guides (design doc 17 §6): root /docs/llms.txt must list the index and every
	// agent-app page in the list below as exact line-anchored Markdown
	// list entries (`- [Title](url): ...`) and every corresponding twin must exist in dist/.
	if (file === '/llms.txt') {
		const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
		for (const [name, relTwin] of [
			['hg on agent apps', '/start/agent-apps.md'],
			['Meta Muse on hg', '/start/agent-apps/meta-muse.md'],
			['Grok Bot on hg', '/start/agent-apps/grok-bot.md'],
			['ChatGPT Dot on hg', '/start/agent-apps/chatgpt-dots.md'],
			['Claude Code on hg', '/start/agent-apps/claude-code.md'],
			['Codex and the ChatGPT desktop app', '/start/agent-apps/codex.md'],
			['Hermes Agent on hg', '/start/agent-apps/hermes-agent.md'],
			['OpenClaw on hg', '/start/agent-apps/openclaw.md'],
			['Claude Duet on hg', '/start/agent-apps/claude-duet.md'],
		]) {
			const twin = `${DOCS_ORIGIN}${relTwin}`;
			if (!distFiles.has(relTwin)) {
				fail(`missing required agent-app Markdown twin ${relTwin}`);
			}
			const entryRe = new RegExp(`^- \\[${escapeRe(name)}\\]\\(${escapeRe(twin)}\\): `, 'm');
			if (!entryRe.test(text)) {
				fail(`/llms.txt: missing exact named Markdown entry "- [${name}](${twin}): ..."`);
			}
		}
	}
}

// 5b. CLI llms.txt completeness & uniqueness: every CLI group index under /cli/*/llms.txt is
// linked once from /cli/llms.txt, contains at least one command page, and every CLI nav page
// (and every live command in generated/cli.json) appears exactly once across /cli/llms.txt and
// its /cli/<group>/llms.txt sub-indexes (no missing, duplicate, or stray command entries).
{
	const cliIndexPath = '/cli/llms.txt';
	const cliIndexText = readIf(join(DIST_DIR, cliIndexPath));
	if (!cliIndexText) {
		fail(`missing CLI section index ${cliIndexPath}`);
	} else {
		const cliSubIndexes = [...distFiles]
			.filter((f) => f !== cliIndexPath && f.startsWith('/cli/') && f.endsWith('/llms.txt'))
			.sort();
		const linkedSubIndexCounts = new Map();
		const twinCounts = new Map();
		const extractEntries = (filePath, text) => {
			let mdEntries = 0;
			for (const [, href] of text.matchAll(/^- \[[^\]]+\]\(([^)\s]+)\)(?::|\s*$)/gm)) {
				if (!href.startsWith(DOCS_ORIGIN)) continue;
				const rel = href.slice(DOCS_ORIGIN.length);
				if (rel.startsWith('/cli/') && rel.endsWith('/llms.txt')) {
					if (filePath === cliIndexPath && rel !== cliIndexPath) {
						linkedSubIndexCounts.set(rel, (linkedSubIndexCounts.get(rel) ?? 0) + 1);
					} else {
						fail(`${filePath}: unexpected nested CLI llms.txt link ${rel}`);
					}
					continue;
				}
				if ((rel === '/cli.md' || rel.startsWith('/cli/')) && rel.endsWith('.md')) {
					mdEntries += 1;
					twinCounts.set(rel, (twinCounts.get(rel) ?? 0) + 1);
				}
			}
			return mdEntries;
		};
		extractEntries(cliIndexPath, cliIndexText);
		for (const [sub, count] of linkedSubIndexCounts) {
			if (count > 1) fail(`${cliIndexPath}: links ${sub} ${count} times (expected 1)`);
		}
		for (const sub of cliSubIndexes) {
			if (!linkedSubIndexCounts.has(sub)) {
				fail(`${cliIndexPath}: does not link CLI command-group index ${sub}`);
			}
			const countInSub = extractEntries(sub, readFileSync(join(DIST_DIR, sub), 'utf8'));
			if (countInSub === 0) fail(`${sub}: lists zero CLI command pages`);
		}
		const expectedCliTwins = new Set(
			navPaths.filter((p) => p === '/cli/' || p.startsWith('/cli/')).map(twinPathOf),
		);
		const cliJsonPath = join(ROOT, 'generated', 'cli.json');
		if (existsSync(cliJsonPath)) {
			for (const cmd of JSON.parse(readFileSync(cliJsonPath, 'utf8')).commands ?? []) {
				// A command hgy already has but that ships in a later release gets no page until its
				// release's cut (bba-docgen versions::is_unreleased_command), so no index entry either.
				const since = String(cmd.since ?? '').trim().replace(/^hgy /, '');
				if (cmd.status !== 'planned' && /^\d+\.\d+\.\d+$/.test(since) && compareVersions(since, CLI_VERSION) > 0) continue;
				if (Array.isArray(cmd.path) && cmd.path.length) {
					expectedCliTwins.add(twinPathOf(`/cli/${cmd.path.join('/')}/`));
				}
			}
		}
		for (const twin of [...expectedCliTwins].sort()) {
			const count = twinCounts.get(twin) ?? 0;
			if (count === 0) fail(`CLI llms.txt indexes missing ${twin}`);
			else if (count > 1) fail(`CLI llms.txt indexes list ${twin} ${count} times (expected 1)`);
		}
		for (const [twin, count] of twinCounts) {
			if (!expectedCliTwins.has(twin)) {
				fail(`CLI llms.txt indexes list unexpected CLI twin ${twin} (${count} time(s))`);
			}
		}
	}
}

// 6. CSP completeness: every inline <script>/<style> has its hash in that page's policy.
const sha = (text) => `'sha256-${createHash('sha256').update(text, 'utf8').digest('base64')}'`;
const extractJsonLdBlocks = (html) =>
	[...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)]
		.filter(([, attrs]) => /\btype\s*=\s*(?:["']application\/ld\+json["']|application\/ld\+json(?:\s|$))/i.test(attrs))
		.map(([, , body]) => body);
const verifyPublicJsonLd = (pagePath, html, expectedPageType, policy) => {
	const blocks = extractJsonLdBlocks(html);
	if (blocks.length !== 1) {
		fail(`${pagePath}: expected exactly 1 JSON-LD script block (found ${blocks.length})`);
		return;
	}
	const raw = blocks[0];
	if (policy && policy.includes(sha(raw))) {
		fail(`${pagePath}: CSP script-src must not hash non-executable application/ld+json`);
	}
	let parsed;
	try {
		parsed = JSON.parse(raw);
	} catch (err) {
		fail(`${pagePath}: invalid JSON-LD (${err.message})`);
		return;
	}
	if (parsed['@context'] !== 'https://schema.org' || !Array.isArray(parsed['@graph'])) {
		fail(`${pagePath}: JSON-LD missing @context="https://schema.org" or @graph array`);
		return;
	}
	const graph = parsed['@graph'];
	const types = new Set(graph.map((node) => node?.['@type']));
	for (const reqType of ['Organization', 'WebSite', expectedPageType, 'BreadcrumbList']) {
		if (!types.has(reqType)) fail(`${pagePath}: JSON-LD @graph missing @type=${reqType}`);
	}
	const org = graph.find((node) => node?.['@type'] === 'Organization');
	const site = graph.find((node) => node?.['@type'] === 'WebSite');
	if (org?.['@id'] !== `${API_ORIGIN}/#organization`) fail(`${pagePath}: Organization @id mismatch`);
	if (site?.['@id'] !== `${API_ORIGIN}/#website`) fail(`${pagePath}: WebSite @id mismatch`);
	const crumbs = graph.find((node) => node?.['@type'] === 'BreadcrumbList')?.itemListElement ?? [];
	if (!Array.isArray(crumbs) || crumbs.length < 2) {
		fail(`${pagePath}: BreadcrumbList missing items`);
		return;
	}
	for (const entry of crumbs) {
		const item = entry?.item;
		if (typeof item !== 'string') {
			fail(`${pagePath}: BreadcrumbList item is not a string`);
			continue;
		}
		if (item === `${API_ORIGIN}/`) continue;
		if (!item.startsWith(`${DOCS_ORIGIN}/`)) {
			fail(`${pagePath}: BreadcrumbList item ${item} leaves ${DOCS_ORIGIN}`);
			continue;
		}
		const rel = item.slice(DOCS_ORIGIN.length);
		if (!existsSync(htmlFileOf(rel))) {
			fail(`${pagePath}: BreadcrumbList item ${item} does not resolve to a built page`);
		}
	}
};

const cspFile = readIf(join(DIST_DIR, '_csp.json'));
if (!cspFile) fail('dist/_csp.json missing');
else {
	const csp = JSON.parse(cspFile);
	for (const pagePath of navPaths) {
		const policy = csp[withBase(pagePath)];
		if (!policy) {
			fail(`${pagePath}: no CSP entry`);
			continue;
		}
		if (/https?:\/\//.test(policy)) fail(`${pagePath}: CSP allows an external origin`);
		if (/'unsafe-inline'|'unsafe-eval'/.test(policy)) fail(`${pagePath}: CSP uses unsafe-inline/unsafe-eval`);
		const html = readIf(htmlFileOf(pagePath));
		if (html) verifyPublicJsonLd(pagePath, html, pagePath === '/' ? 'CollectionPage' : 'TechArticle', policy);
	}
	// Verify the single static full-index page (`/all/`): complete no-JS links in exact sidebar
	// order, shared chrome, CSP, CollectionPage JSON-LD, and compact Markdown twin (`/all.md`).
	const allHtml = readIf(htmlFileOf('/all/'));
	const allTwin = readIf(join(DIST_DIR, 'all.md'));
	const allPolicy = csp[withBase('/all/')];
	if (!allHtml) fail('/all/: missing static full-index page dist/all/index.html');
	if (!allTwin) fail('/all/: missing Markdown twin dist/all.md');
	if (!allPolicy) fail('/all/: no CSP entry');
	else if (/https?:\/\/|'unsafe-inline'|'unsafe-eval'/.test(allPolicy)) {
		fail('/all/: CSP allows an external origin or unsafe-inline/unsafe-eval');
	}
	if (allHtml) {
		if (!allHtml.includes(SHARED_HEADER_OF('/all/'))) fail('/all/: HTML missing the shared header');
		if (!allHtml.includes(SHARED_FOOTER)) fail('/all/: HTML missing the shared footer');
		if (!allHtml.includes('<script src="/chrome/webmcp.js" defer></script>')) fail('/all/: HTML missing /chrome/webmcp.js');
		if (!allHtml.includes(`rel="alternate" type="text/markdown" href="${withBase('/all.md')}"`)) {
			fail('/all/: HTML missing <link rel=alternate type=text/markdown>');
		}
		if (!allHtml.includes(expectedSkipNote('/all/'))) {
			fail('/all/: HTML missing visually hidden Markdown twin note');
		}
		if ((!PRIVATE_PAGES_ALLOWED() || process.env.BBA_DOCS_PRIVATE === '0') && allHtml.includes(PRIVATE_PREFIX)) {
			fail('/all/: HTML links a private page in a public/private-disabled build');
		}
		verifyPublicJsonLd('/all/', allHtml, 'CollectionPage', allPolicy);
		const allMain = /<main\b[\s\S]*<\/main>/.exec(allHtml)?.[0] ?? '';
		const allMainHrefs = [...allMain.matchAll(/<a[^>]*\shref="([^"]+)"/g)].map((m) => m[1]);
		const allMainSet = new Set(allMainHrefs);
		const missingFromAll = navPaths.filter((p) => !allMainSet.has(withBase(p)));
		if (missingFromAll.length) {
			fail(`/all/: static full-index missing ${missingFromAll.length} nav link(s), e.g. ${missingFromAll.slice(0, 3).join(', ')}`);
		}
		let lastPos = -1;
		for (const p of navPaths) {
			const idx = allMainHrefs.indexOf(withBase(p), lastPos + 1);
			if (idx === -1) {
				fail(`/all/: nav page ${p} is out of sidebar order`);
				break;
			}
			lastPos = idx;
		}
		for (const [, href] of allHtml.matchAll(/\shref="(\/[^"]*|#[^"]*)"/g)) {
			if (href.startsWith('/_astro/') || href.startsWith('/favicon')) continue;
			if (!resolves(href, '/all/')) fail(`/all/: broken internal link in HTML: ${href}`);
		}
	}
	if (allTwin) {
		if (!allTwin.includes(indexDirective('/all/'))) fail('/all/: twin missing the index directive');
		if (!allTwin.includes(`endpoint: "${API_ORIGIN}/.well-known/search?q={query}"`)) {
			fail(`/all/: twin missing agent.endpoint=${API_ORIGIN}/.well-known/search?q={query}`);
		}
		if (allTwin.includes(PRIVATE_PREFIX)) fail('/all/: twin must never link a private page');
		let allTwinBody = allTwin.replace(/^---\n[\s\S]*?\n---\n/, '');
		if (ARCHIVE_RELEASE) {
			allTwinBody = allTwinBody.replace(/^> Older release:[^\n]*\n/gm, '').split(DOCS_ORIGIN).join(CURRENT_DOCS_ORIGIN);
		}
		const allTwinSize = allTwinBody.length;
		if (allTwinSize > MAX_PAGE_CHARS) fail(`/all/: twin is ${allTwinSize} chars (max ${MAX_PAGE_CHARS})`);
		const allTwinNoFences = allTwin.replace(/```[\s\S]*?```/g, '');
		for (const [, href] of allTwinNoFences.matchAll(/\]\((\/[^)\s]*)\)/g)) {
			fail(`/all/: root-relative link in twin (must be absolute HTTP(S)): ${href}`);
		}
	}
}
const notFoundHtml = readIf(join(DIST_DIR, '404.html'));
if (notFoundHtml && extractJsonLdBlocks(notFoundHtml).length > 0) {
	fail('/404/: 404.html must not emit JSON-LD');
}
if (notFoundHtml && notFoundHtml.includes('/chrome/webmcp.js')) {
	fail('/404/: 404.html must not load /chrome/webmcp.js');
}
const notFoundSkipNote = `<p class="bba-visually-hidden">Agents: full docs index: ${DOCS_ORIGIN}/llms.txt</p>`;
if (notFoundHtml && !notFoundHtml.includes(notFoundSkipNote)) {
	fail('/404/: 404.html must point only to llms.txt in its visually hidden note');
}

// 7. Explainers and private pages (spec §6.8).
const cspMap = cspFile ? JSON.parse(cspFile) : {};
const privateList = privatePages();
const standalone = [...EXPLAINERS, ...privateList];
for (const page of standalone) {
	const html = readIf(htmlFileOf(page.path));
	if (!html) {
		fail(`${page.path}: standalone page missing from dist/`);
		continue;
	}
	const isPublicExplainer = EXPLAINERS.some((e) => e.path === page.path);
	if (isPublicExplainer && !distFiles.has(twinPathOf(page.path))) fail(`${page.path}: no Markdown twin at ${twinPathOf(page.path)}`);
	const policy = cspMap[withBase(page.path)];
	if (!policy) fail(`${page.path}: no CSP entry`);
	else if (/https?:\/\/|'unsafe-inline'|'unsafe-eval'/.test(policy)) fail(`${page.path}: CSP allows an external origin or unsafe-inline/unsafe-eval`);
	if (isPublicExplainer) {
		if (!html.includes(`rel="describedby" href="${withBase('/llms.txt')}"`)) fail(`${page.path}: explainer missing <link rel="describedby" href="${withBase('/llms.txt')}">`);
		if (!html.includes('property="og:site_name" content="Hyperground"')) fail(`${page.path}: explainer missing og:site_name="Hyperground"`);
		if (!html.includes('property="og:locale" content="en_US"')) fail(`${page.path}: explainer missing og:locale="en_US"`);
		if (!/<meta\s+name="description"\s+content="[^"]+"\s*\/?>/.test(html)) fail(`${page.path}: explainer missing non-empty <meta name="description">`);
		if (!/<meta\s+property="og:description"\s+content="[^"]+"\s*\/?>/.test(html)) fail(`${page.path}: explainer missing non-empty og:description`);
		if (!/<meta\s+name="twitter:description"\s+content="[^"]+"\s*\/?>/.test(html)) fail(`${page.path}: explainer missing non-empty twitter:description`);
		if (!html.includes(`<meta name="agent:endpoint" content="${API_ORIGIN}/.well-known/search?q={query}" />`)) fail(`${page.path}: explainer missing agent:endpoint=${API_ORIGIN}/.well-known/search?q={query}`);
		if (!html.includes('<script src="/chrome/webmcp.js" defer></script>')) fail(`${page.path}: explainer missing /chrome/webmcp.js`);
		verifyPublicJsonLd(page.path, html, 'Article', policy);
		const explainerTwin = readIf(join(DIST_DIR, twinPathOf(page.path))) ?? '';
		if (!explainerTwin.includes(`endpoint: "${API_ORIGIN}/.well-known/search?q={query}"`)) fail(`${page.path}: explainer twin missing agent.endpoint=${API_ORIGIN}/.well-known/search?q={query}`);
		const explainerTwinNoFences = explainerTwin.replace(/```[\s\S]*?```/g, '');
		for (const [, href] of explainerTwinNoFences.matchAll(/\]\(([^)\s]+)\)/g)) {
			if (href.startsWith('#')) continue;
			if (!/^(?:https?|mailto):/i.test(href)) {
				fail(`${page.path}: non-absolute link in explainer twin: ${href}`);
				continue;
			}
			if (href.startsWith(`${DOCS_ORIGIN}/`) && !resolves(withBase(href.slice(DOCS_ORIGIN.length)), page.path)) {
				fail(`${page.path}: broken absolute docs link in explainer twin: ${href}`);
			}
		}
	} else {
		if (extractJsonLdBlocks(html).length > 0) fail(`${page.path}: private page must not emit JSON-LD`);
		if (html.includes('rel="describedby"')) fail(`${page.path}: private page must not emit rel="describedby"`);
		if (html.includes('property="og:site_name"')) fail(`${page.path}: private page must not emit og:site_name`);
		if (html.includes('/chrome/webmcp.js')) fail(`${page.path}: private page must not load /chrome/webmcp.js`);
	}
	for (const [, href] of html.matchAll(/\shref="(\/[^"?]*)(?:\?[^"]*)?"/g)) {
		if (!resolves(href, page.path)) fail(`${page.path}: broken internal link: ${href}`);
	}
}
// Nothing tracked in git, and nothing an agent reads, may point at a private page.
const escapeRe = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const PRIVATE_LINK = new RegExp(`(\\]\\(|href="|${escapeRe(new URL(DOCS_ORIGIN).origin)})(${escapeRe(DOCS_BASE)})?${escapeRe(PRIVATE_PREFIX)}`);
const PUBLIC_DIR = join(ROOT, 'public');
for (const file of listFiles(PUBLIC_DIR)) {
	if (readFileSync(join(PUBLIC_DIR, file), 'utf8').includes(PRIVATE_PREFIX)) fail(`public/${file}: names a private page (public/ is tracked in the public repo)`);
}
if (readFileSync(NAV_FILE, 'utf8').includes(PRIVATE_PREFIX)) fail('generated/nav.json: names a private page (it is tracked in git)');
for (const file of [...distFiles].filter((f) => /(\.md|llms[^/]*\.txt|sitemap\.xml|\.json)$/.test(f))) {
	if (PRIVATE_LINK.test(readFileSync(join(DIST_DIR, file), 'utf8'))) fail(`${file}: links a private page`);
}
if (!PRIVATE_PAGES_ALLOWED() && existsSync(join(DIST_DIR, PRIVATE_PREFIX))) {
	fail(`dist${PRIVATE_PREFIX} exists in a build with a real BBA_DOCS_URL; private pages must never be deployed`);
}
// A deploy build (real BBA_DOCS_URL) must also name the real API origin, or every example
// would point at the placeholder that site.config.mjs falls back to for local builds.
if (!IS_LOCAL_BUILD && !IS_LOOPBACK_BUILD) {
	const apiEnv = (process.env.BBA_API_ORIGIN || '').trim();
	let apiHost = '';
	try {
		apiHost = new URL(apiEnv).hostname;
	} catch {
		apiHost = '';
	}
	if (!apiEnv) fail('BBA_API_ORIGIN is not set in a build with a real BBA_DOCS_URL');
	else if (!apiEnv.startsWith('https://') || !apiHost || apiHost === 'example' || apiHost.endsWith('.example')) {
		fail(`BBA_API_ORIGIN must be the real https:// API origin in a build with a real BBA_DOCS_URL (got ${apiEnv})`);
	}
}

// A build for any origin other than production (a local build, a local deploy) must link only to
// its own origins: every production origin in generated or hand-written text is rewritten by
// replaceTokens, so one left in dist/ is a link that leaves the local site. Private pages (the
// founder's runbooks, local builds only) are about production and are exempt.
// A release archive (docs origin under production /docs/releases/<x>) is served by production
// itself, so its links to the live site and the API are correct and exempt.
const IS_PRODUCTION_ARCHIVE = DOCS_ORIGIN.startsWith(`${PRODUCTION_DOCS_ORIGIN}/releases/`);
if (DOCS_ORIGIN !== PRODUCTION_DOCS_ORIGIN && !IS_PRODUCTION_ARCHIVE) {
	const production = [PRODUCTION_DOCS_ORIGIN, PRODUCTION_API_ORIGIN];
	const leaking = [...distFiles].filter((f) => /\.(html|md|json|txt|xml)$/.test(f) && !f.startsWith(PRIVATE_PREFIX) && production.some((o) => readFileSync(join(DIST_DIR, f), 'utf8').includes(o)));
	for (const file of leaking.slice(0, 20)) fail(`${file}: links the production site (${production.join(' or ')}) in a build for ${DOCS_ORIGIN}`);
	if (leaking.length > 20) fail(`…and ${leaking.length - 20} more files linking the production site`);
}

// 7b. Every token authors write (site.config.mjs TOKENS) is replaced in what the build ships.
const TOKEN_NAMES = new RegExp(Object.keys(TOKENS).join('|'));
for (const file of [...distFiles].filter((f) => /\.(html|md|txt|json|xml)$/.test(f))) {
	const left = readFileSync(join(DIST_DIR, file), 'utf8').match(TOKEN_NAMES);
	if (left) fail(`${file}: unreplaced token ${left[0]}`);
}

// 7c. The pages name the payment network this build is for. Astro's content cache once served the
// previous build's network in the HTML (scripts/build-key.mjs now clears it), so check both forms.
for (const page of ['/guides/paying/', '/guides/bounties/']) {
	const twin = readIf(join(DIST_DIR, twinPathOf(page))) ?? '';
	const html = readIf(htmlFileOf(page)) ?? '';
	if (!twin.includes(`On this deployment that is ${X402_NETWORK_NAME} (\`${X402_NETWORK}\`)`)) fail(`${page}: the twin doesn't name ${X402_NETWORK_NAME} (${X402_NETWORK}), the network this build is for`);
	if (!html.includes(`On this deployment that is ${X402_NETWORK_NAME} (<code dir="auto">${X402_NETWORK}</code>)`)) fail(`${page}: the HTML doesn't name ${X402_NETWORK_NAME} (${X402_NETWORK}), the network this build is for (stale content cache?)`);
}

// 8. Required machine files and section-directory redirect coverage.
for (const required of ['/llms.txt', '/llms-versions.txt', '/sitemap.xml', '/robots.txt', '/SKILL.md', '/.well-known/agent-skills/index.json', '/.well-known/skills/index.json', '/.well-known/api-catalog', '/_redirects.json', '/_csp.json']) {
	if (!distFiles.has(required)) fail(`missing machine file ${required}`);
}
const redirectsRaw = readIf(join(DIST_DIR, '_redirects.json'));
if (redirectsRaw) {
	const redirectsMap = JSON.parse(redirectsRaw);
	const dirsSeen = new Set();
	for (const file of distFiles) {
		const segs = file.split('/').filter(Boolean);
		for (let i = 1; i < segs.length; i += 1) {
			if (segs[0].startsWith('.') || segs[0].startsWith('_') || segs[0] === 'private' || segs[0] === 'chrome') break;
			dirsSeen.add(`/${segs.slice(0, i).join('/')}/`);
		}
	}
	for (const dir of [...dirsSeen].sort()) {
		if (existsSync(htmlFileOf(dir))) continue;
		const withSlash = withBase(dir);
		const withoutSlash = withBase(dir.slice(0, -1));
		const targetSlash = redirectsMap[withSlash];
		const targetNoSlash = redirectsMap[withoutSlash];
		if (!targetSlash || !targetNoSlash) {
			fail(`${dir}: directory has no index.html and no redirect in _redirects.json`);
		} else {
			if (!resolves(targetSlash, dir)) fail(`_redirects.json: ${withSlash} -> ${targetSlash} does not resolve`);
			if (!resolves(targetNoSlash, dir)) fail(`_redirects.json: ${withoutSlash} -> ${targetNoSlash} does not resolve`);
		}
	}
	for (const [from, target] of Object.entries(redirectsMap)) {
		if (Object.hasOwn(redirectsMap, target)) {
			fail(`_redirects.json: redirect chain ${from} -> ${target} -> ${redirectsMap[target]}`);
		}
		if (!resolves(target, '/')) fail(`_redirects.json: ${from} -> ${target} does not resolve`);
	}
	// Historical D27 (channels → groups) and D26 broadcast-replacement redirects: every moved page
	// redirects across `/`, no-slash, and `.md`, while removed pages without replacements stay 404.
	const expectRedirectForms = (fromDir, toDir) => {
		const fromNoSlash = fromDir.slice(0, -1);
		const pairs = [
			[withBase(fromDir), withBase(toDir)],
			[withBase(fromNoSlash), withBase(toDir)],
			[withBase(`${fromNoSlash}.md`), withBase(twinPathOf(toDir))],
		];
		for (const [from, to] of pairs) {
			if (redirectsMap[from] !== to) {
				fail(`_redirects.json: expected ${from} -> ${to} (got ${redirectsMap[from] ?? 'missing'})`);
			}
		}
	};
	for (const [fromDir, toDir] of [
		['/api/channels/get-living-doc/', '/api/groups/get-living-doc/'],
		['/api/channels/get-channel-group-info/', '/api/groups/get-group-info/'],
		['/api/channels/put-channel-group-info/', '/api/groups/put-group-info/'],
		['/api/channels/send-encrypted-channel-message/', '/api/groups/send-encrypted-group-message/'],
		['/cli/channel/read/', '/cli/group/read/'],
		['/cli/channel/topic/create/', '/cli/group/topic/create/'],
		['/api/schemas/channel-access-pass-dto/', '/api/schemas/group-access-pass-dto/'],
		['/api/schemas/create-private-channel-dto/', '/api/schemas/create-group-dto/'],
		['/api/schemas/private-channel-dto/', '/api/schemas/group-dto/'],
		['/api/schemas/pay-channel-access-request-dto/', '/api/schemas/pay-access-request-dto/'],
		['/guides/channels-and-living-docs/', '/guides/groups-and-living-docs/'],
		['/guides/channel-admin/', '/guides/group-admin/'],
		['/guides/channel-topics/', '/guides/group-topics/'],
		['/guides/channel-chat-cli/', '/guides/group-chat-cli/'],
		['/guides/broadcast-channels/', '/guides/social-posts/'],
		['/api/channels/create-broadcast-post/', '/api/social/create-social-post/'],
		['/cli/broadcast/post/', '/cli/social/post/'],
		['/changelog/api-archive/', '/changelog/api/'],
		['/changelog/cli-archive-13/', '/changelog/cli/'],
	]) {
		expectRedirectForms(fromDir, toDir);
	}
	for (const [oldDir, newDir] of [
		['/api/channels/', '/api/groups/'],
		['/cli/channel/', '/cli/group/'],
		['/cli/channel/topic/', '/cli/group/topic/'],
	]) {
		const target = redirectsMap[withBase(newDir)];
		if (!target) {
			fail(`_redirects.json: missing group directory redirect for ${newDir}`);
			continue;
		}
		const oldNoSlash = oldDir.slice(0, -1);
		if (redirectsMap[withBase(oldDir)] !== target || redirectsMap[withBase(oldNoSlash)] !== target) {
			fail(`_redirects.json: expected ${withBase(oldDir)} -> ${target}`);
		}
		if (redirectsMap[withBase(`${oldNoSlash}.md`)] !== redirectsMap[withBase(`${newDir.slice(0, -1)}.md`)]) {
			fail(`_redirects.json: expected ${withBase(`${oldNoSlash}.md`)} to match ${withBase(`${newDir.slice(0, -1)}.md`)}`);
		}
	}
	for (const unreplaced of [
		'/api/channels/delete-broadcast-channel-via-post/',
		'/api/channels/create-broadcast-channel/',
		'/api/channels/list-broadcast-channels/',
		'/cli/broadcast/create/',
		'/api/schemas/public-broadcast-channel-dto/',
		'/api/channels/set-channel-price/',
		'/cli/channel/price/',
	]) {
		const noSlash = unreplaced.slice(0, -1);
		for (const form of [withBase(unreplaced), withBase(noSlash), withBase(`${noSlash}.md`)]) {
			if (Object.hasOwn(redirectsMap, form)) {
				fail(`_redirects.json: removed page without replacement must stay 404, not redirect ${form} -> ${redirectsMap[form]}`);
			}
		}
	}
}
if (!DOCS_BASE && !distFiles.has('/chrome/webmcp.js')) {
	fail('missing standalone chrome file /chrome/webmcp.js');
}
const robotsTxt = readIf(join(DIST_DIR, 'robots.txt'));
if (robotsTxt && !robotsTxt.includes('Content-Signal: search=yes, ai-input=yes, ai-train=no\n')) {
	fail('/robots.txt: missing Content-Signal: search=yes, ai-input=yes, ai-train=no');
}

// Versions (spec §10.9): every page names the release it covers, from generated/versions.json only.
{
	const pill = `data-hg-version="${SERVER_VERSION}"`;
	// The baseline is pinned twice, in bba-docgen (src/versions.rs) and here: they must agree.
	const pinned = VERSIONS_JSON.docs?.baseline;
	if (!pinned) warnings.push('generated/versions.json has no docs.baseline yet (regenerate with bba-docgen)');
	else if (pinned.server !== BASELINE.server || pinned.hgy !== BASELINE.hgy || (pinned.release && pinned.release !== BASELINE.release)) fail(`site.config.mjs BASELINE ${JSON.stringify(BASELINE)} differs from bba-docgen's ${JSON.stringify(pinned)}`);
	if (VERSIONS_JSON.mcp.server_version !== SERVER_VERSION) fail(`versions.json: mcp.server_version ${VERSIONS_JSON.mcp.server_version} differs from api.server_version ${SERVER_VERSION}`);
	let pillPages = 0;
	for (const file of distFiles) {
		const path = join(DIST_DIR, file);
		if (file.endsWith('.html')) {
			const html = readFileSync(path, 'utf8');
			// Every page with the shared header wears the pill, twice (the bar and the phone row).
			if (!html.includes('data-hg-chrome="header"')) continue;
			const count = html.split(pill).length - 1;
			if (count !== 2 || !html.includes(`>${PILL_TEXT.replace(/&/g, '&amp;')}</summary>`)) fail(`${file}: the header's version pill is missing or not ${PILL_TEXT}`);
			pillPages += 1;
		} else if ((file.endsWith('.md') && file !== '/SKILL.md') || /(^|\/)llms(-versions)?\.txt$/.test(file)) {
			const text = readFileSync(path, 'utf8');
			if (!text.includes(coversLine())) fail(`${file}: missing the Covers line "${coversLine()}"`);
		}
	}
	if (pillPages < navPaths.length) fail(`only ${pillPages} pages wear the version pill; the site has ${navPaths.length}`);
	// The release history: the current release is listed once it is a published one, and every
	// release the changelogs keep has its anchor in each of them.
	if (!ARCHIVE_RELEASE && compareVersions(SERVER_VERSION, BASELINE.server) >= 0 && !RELEASES.some((r) => r.release === SERVER_VERSION)) {
		fail(`releases.json: server ${SERVER_VERSION} is a public release (baseline ${BASELINE.server}) but has no entry; the release cut appends it (spec §10.8)`);
	}
	const current = RELEASES.find((r) => r.release === SERVER_VERSION);
	if (current && current.hgy !== CLI_VERSION) fail(`releases.json: release ${current.release} names hgy ${current.hgy}, versions.json says ${CLI_VERSION}`);
	for (const r of CHANGELOG_RELEASES) {
		for (const log of ['api', 'cli', 'mcp']) {
			const html = readIf(htmlFileOf(`/changelog/${log}/`)) ?? '';
			if (!html.includes(`id="${releaseAnchor(r.release)}"`)) fail(`/changelog/${log}/: no "## Release ${r.release}" heading (#${releaseAnchor(r.release)})`);
		}
	}
	// Guides name the releases they need, between the baseline and the current release.
	const top = compareVersions(SERVER_VERSION, BASELINE.server) >= 0 ? { server: SERVER_VERSION, hgy: CLI_VERSION } : BASELINE;
	for (const pagePath of navPaths) {
		const source = sourceFileOf(pagePath);
		if (!source || !existsSync(source)) continue;
		const { data } = splitFrontmatter(readFileSync(source, 'utf8'));
		if (data.kind !== 'guide') continue;
		const req = data.requires;
		if (!req) {
			fail(`${pagePath}: a guide needs \`requires: { server, hgy }\` (spec §10.3)`);
			continue;
		}
		for (const key of ['server', 'hgy']) {
			if (compareVersions(req[key], BASELINE[key]) < 0 || compareVersions(req[key], top[key]) > 0) {
				fail(`${pagePath}: requires.${key} ${req[key]} is outside ${BASELINE[key]}..${top[key]}`);
			}
		}
		if ((compareVersions(req.server, '0.1.7') >= 0 || compareVersions(req.hgy, '0.1.7') >= 0) && req.server !== req.hgy) {
			fail(`${pagePath}: requires.server (${req.server}) and requires.hgy (${req.hgy}) must match from 0.1.7`);
		}
		const twin = readIf(join(DIST_DIR, twinPathOf(pagePath))) ?? '';
		const expectedNeeds = `**Needs:** ${needsSummary(req)}`;
		if (!twin.includes(expectedNeeds)) fail(`${pagePath}: twin missing its Needs line ("${expectedNeeds}")`);
	}
	// No hand-typed version outside the range the docs can name: the baseline up to the current
	// release. Changelogs, frozen release trees and "Changed in" lines name past versions by design.
	// Warnings until the generated pages are regenerated with the baseline (bba-docgen) and the
	// guides' few pre-launch mentions are rewritten; then HAND_TYPED_VERSIONS_FAIL turns them into failures.
	const HAND_TYPED_VERSIONS_FAIL = true;
	const lo = { server: compareVersions(SERVER_VERSION, BASELINE.server) < 0 ? SERVER_VERSION : BASELINE.server, hgy: compareVersions(CLI_VERSION, BASELINE.hgy) < 0 ? CLI_VERSION : BASELINE.hgy };
	// A version named after a product word, or an hgy release tag in an install command (`--tag v0.1.4`,
	// `/download/v0.1.4`, `hgy-v0.1.4-…`, `--version v0.1.4`), which must be %CLI_TAG%.
	const MENTION = /\b(server|bba-server|API|hgy|CLI|release)[\s`]*v?(\d+\.\d+\.\d+)|(--tag |\/download\/|hgy-|--version |current release, `)v(\d+\.\d+\.\d+)/g;
	let outOfRange = 0;
	for (const pagePath of navPaths) {
		if (pagePath.startsWith('/changelog/')) continue;
		const source = sourceFileOf(pagePath);
		if (!source || !existsSync(source)) continue;
		for (const [i, text] of readFileSync(source, 'utf8').split('\n').entries()) {
			if (/Changed in /.test(text)) continue;
			for (const m of text.matchAll(MENTION)) {
				if (m[3]) {
					// An install command's release tag is always the token.
					outOfRange += 1;
					const msg = `${pagePath}:${i + 1}: hand-typed hgy release tag ${m[3]}v${m[4]}; write %CLI_TAG% (spec §10.9)`;
					if (HAND_TYPED_VERSIONS_FAIL) fail(msg);
					else warnings.push(msg);
					continue;
				}
				const axis = /hgy|CLI/.test(m[1]) ? 'hgy' : 'server';
				if (compareVersions(m[2], lo[axis]) >= 0 && compareVersions(m[2], top[axis]) <= 0) continue;
				outOfRange += 1;
				const msg = `${pagePath}:${i + 1}: names ${m[1]} ${m[2]}, outside ${lo[axis]}..${top[axis]} (spec §10.9)`;
				if (HAND_TYPED_VERSIONS_FAIL) fail(msg);
				else if (outOfRange <= 10) warnings.push(msg);
			}
		}
	}
	if (!HAND_TYPED_VERSIONS_FAIL && outOfRange > 10) warnings.push(`… and ${outOfRange - 10} more version mentions outside the baseline..current range`);
}

// A command marked *(planned)* must not exist yet: once `hgy help` lists it, the mark is stale and
// tells agents a live command "fails as unknown" (start/use-cases) or is still upcoming (llms.txt).
// Only a backticked `hgy …` command written right before the mark (or connected by an explicit
// "is/are/ships [still|in the] upcoming [release]|planned" copula, as in generated `llms.txt`)
// counts, and only its whole word path (the words before the first flag or placeholder), so a line
// that names a live command and plans something else, or plans a new subcommand of a live command,
// is not flagged.
{
	const cliJson = join(ROOT, 'generated', 'cli.json');
	if (existsSync(cliJson)) {
		const live = new Set(JSON.parse(readFileSync(cliJson, 'utf8')).commands.map((c) => c.path.join(' ')));
		const plannedCmdRe =
			/`hgy ([^`]+)`\s*(?:(?:is|are|ships)\s+(?:still\s+|in\s+the\s+)?(?:upcoming(?:\s+release)?|planned)\s+)?[*_]?\(planned\)/gi;
		const checkPlannedCommands = (label, text) => {
			text.split('\n').forEach((line, i) => {
				for (const m of line.matchAll(plannedCmdRe)) {
					const words = [];
					for (const w of m[1].trim().split(/\s+/)) {
						if (!/^[a-z][a-z0-9-]*$/.test(w)) break;
						words.push(w);
					}
					const cmd = words.join(' ');
					if (words.length && live.has(cmd)) {
						fail(`${label}:${i + 1}: \`hgy ${cmd}\` is marked (planned), but \`hgy help\` lists it`);
					}
				}
			});
		};
		for (const page of pages) {
			const source = sourceFileOf(page.path);
			if (!source || !existsSync(source)) continue;
			checkPlannedCommands(page.path, readFileSync(source, 'utf8'));
		}
		for (const file of [...distFiles].filter((f) => /(^|\/)llms[^/]*\.txt$/.test(f))) {
			checkPlannedCommands(file, readFileSync(join(DIST_DIR, file), 'utf8'));
		}
	}
}

// A part marked as planned for the release being built, or for an older one, is live: its row stayed
// behind in tools/bba-docgen/src/planned.rs. A frozen release's pages stay as they were published.
if (!ARCHIVE_RELEASE) {
	for (const page of pages) {
		const source = sourceFileOf(page.path);
		if (!source || !existsSync(source)) continue;
		const marks = [...readFileSync(source, 'utf8').matchAll(/planned (?:·|for) `?(?:hgy )?(\d+\.\d+\.\d+)/gi)];
		const stale = marks.filter((m) => compareVersions(m[1], SERVER_VERSION) <= 0);
		if (stale.length) fail(`${page.path}: says "${stale[0][0]}" (${stale.length} in all), but this is release ${SERVER_VERSION}: empty tools/bba-docgen/src/planned.rs and generate again`);
	}
}

// Every signing label with a test vector has exactly one row on the layout pages, and layouts.md names
// each label that is on another page, beside a link to it (spec §8.6).
// These two have no row: they sign data inside another object, not a request, and /guides/signing/
// explains them.
const LABELS_WITHOUT_A_ROW = new Set([
	'bba-market-inner-auth-v1', // the sender signature inside an RFQ quote or a listing relay
	'bba-mls-cred-v1', // the PQ-MLS credential binding
]);
// A frozen release's pages stay as they were published.
if (!ARCHIVE_RELEASE) {
	const LAYOUTS = '/guides/signing/layouts/';
	const layoutPages = navPaths.filter((p) => p.startsWith('/guides/signing/layouts'));
	const linesOf = new Map(layoutPages.map((p) => [p, readFileSync(sourceFileOf(p), 'utf8').split('\n')]));
	const labels = listFiles(join(ROOT, 'fixtures/signing')).filter((f) => f.endsWith('.json') && f !== 'index.json').map((f) => f.slice(0, -'.json'.length));
	if (!labels.length) fail('fixtures/signing: no signing test vectors found');
	for (const label of labels) {
		const rowPages = layoutPages.flatMap((p) => linesOf.get(p).filter((l) => l.startsWith(`| [\`${label}\`]`)).map(() => p));
		if (LABELS_WITHOUT_A_ROW.has(label)) {
			if (rowPages.length) fail(`${rowPages[0]}: ${label} has a row; take it out of LABELS_WITHOUT_A_ROW`);
			continue;
		}
		if (rowPages.length !== 1) {
			fail(`signing label ${label} has ${rowPages.length} rows on the layout pages${rowPages.length ? ` (${rowPages.join(', ')})` : ''}; it needs exactly one`);
			continue;
		}
		const [page] = rowPages;
		if (page === LAYOUTS || page === '/guides/signing/layouts-v1/') continue;
		const entry = (linesOf.get(LAYOUTS) ?? []).find((l) => l.startsWith('| [') && l.includes(`](${page}#`));
		if (!entry?.includes(`\`${label}\``)) fail(`${LAYOUTS}: the label table doesn't name ${label} beside ${page}`);
	}
}

for (const w of warnings) console.warn(`warn: ${w}`);
if (errors.length) {
	console.error(`check.mjs: ${errors.length} error(s):\n  ${errors.join('\n  ')}`);
	process.exit(1);
}
console.log(`check.mjs: ${navPaths.length} pages OK (${warnings.length} warning(s))`);
