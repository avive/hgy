// The shared chrome in the docs build (docs/website-spec.md §5): the one header every Hyperground
// page wears, the left contents of a long page, and the one theme setting. Runs after `astro build`
// and before agent-layer.mjs, which hashes every inline script into the CSP.
//
// - Copies chrome.css, chrome.js the wordmarks and the motto font from ../design-system/chrome/ into
//   dist/chrome/, the same files the website serves.
// - In every built page that holds a marker (the standalone explainers, served from public/),
//   replaces it with what draw-the-chrome.ts draws for this build's origins:
//     <!-- hg-chrome-head -->  the theme script that runs before the first paint, the shared icons,
//                              chrome.css and chrome.js; on a public page also its canonical, twin,
//                              share card and agent:* tags (headFor)
//     <!-- hg-header -->       the header, with the menu button when the page has contents and the
//                              version pill (spec §10.2)
//     <!-- hg-contents -->     the contents, from each <section id="…"> and its first <h2>
//     <!-- hg-footer -->       the footer
// A page with a marker left over, or with contents but no sections, stops the build.
//
// On every Starlight page with three or more sections, it also lists the page's sections (its <h2>s,
// with their <h3>s under them) in the left sidebar, nested under the page's own entry, so every long
// page has its contents on the left (founder, 13 December: "all complex docs need a TOC on the
// left"). Starlight's right-hand "On this page" is off (astro.config.mjs). chrome.js marks the
// section being read.
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { API_ORIGIN, DOCS_BASE, DOCS_ORIGIN, PRIVATE_PREFIX, twinPathOf, withBase, withVersionPill } from '../site.config.mjs';
import { baseLink } from '../src/plugins/remark-origins.mjs';
import { DIST_DIR, listFiles } from './lib.mjs';
import { docsStructuredData, jsonInHtml } from './structured-data.mjs';
import {
	THEME_FIRST,
	drawTheContents,
	drawTheFooter,
	drawTheHeader,
	ICON_TAGS,
	drawPublicHeadTags,
} from '../../design-system/chrome/draw-the-chrome.ts';

const CHROME_DIR = fileURLToPath(new URL('../../design-system/chrome/', import.meta.url));
const CHROME_FILES = ['chrome.css', 'chrome.js', 'webmcp.js', 'hyperground.svg', 'hyperground-light.svg', 'manrope-latin-800-normal.woff2'];
const NAV = JSON.parse(readFileSync(join(CHROME_DIR, 'site-nav.json'), 'utf8'));
const ORIGINS = { site: API_ORIGIN, docs: DOCS_ORIGIN };

// Under /docs (spec §2.0) the website at the site root serves /chrome/ for both; a build at an
// origin's root carries its own copy.
if (!DOCS_BASE) {
	mkdirSync(join(DIST_DIR, 'chrome'), { recursive: true });
	for (const name of CHROME_FILES) copyFileSync(join(CHROME_DIR, name), join(DIST_DIR, 'chrome', name));
}

const escapeAttr = (text) => text.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');

/** A standalone page's head: the theme script, the shared icons and chrome files and, on a public
 *  page (not under /private/), its canonical address, its Markdown twin, the share card and the
 *  agent:* tags (website-spec §6.1), from the page's own <title> and description. */
function headFor(html, pagePath) {
	const parts = [`<script>${THEME_FIRST}</script>`, ICON_TAGS, '<link rel="stylesheet" href="/chrome/chrome.css">', '<script src="/chrome/chrome.js" defer></script>'];
	if (!pagePath.startsWith(PRIVATE_PREFIX)) {
		const title = decodeEntities(/<title>([^<]*)<\/title>/.exec(html)?.[1]?.trim() ?? '');
		const description = decodeEntities(/<meta name="description" content="([^"]*)"/.exec(html)?.[1] ?? '');
		if (!title || !description) throw new Error(`chrome.mjs: ${pagePath} needs a <title> and a <meta name="description">`);
		const url = `${DOCS_ORIGIN}${pagePath}`;
		const jsonLd = jsonInHtml(
			docsStructuredData({
				apiOrigin: API_ORIGIN,
				docsOrigin: DOCS_ORIGIN,
				pagePath,
				title,
				description,
				kind: 'explainer',
			}),
		);
		parts.push(
			'<script src="/chrome/webmcp.js" defer></script>',
			`<link rel="canonical" href="${escapeAttr(url)}">`,
			`<link rel="alternate" type="text/markdown" href="${escapeAttr(withBase(twinPathOf(pagePath)))}">`,
			`<link rel="describedby" href="${escapeAttr(withBase('/llms.txt'))}">`,
			'<meta property="og:type" content="article">',
			'<meta property="og:site_name" content="Hyperground">',
			'<meta property="og:locale" content="en_US">',
			`<meta property="og:title" content="${escapeAttr(title)}">`,
			`<meta property="og:description" content="${escapeAttr(description)}">`,
			`<meta property="og:url" content="${escapeAttr(url)}">`,
			'<meta name="twitter:card" content="summary_large_image">',
			drawPublicHeadTags(ORIGINS, { title, description }),
			`<script type="application/ld+json">${jsonLd}</script>`,
		);
	}
	return parts.join('\n  ');
}

/** The menu item a page belongs to: the item whose path it is under, else Docs. */
function currentItem(pagePath) {
	const docsItems = NAV.header.filter((item) => item.href.startsWith('docs:/') && item.href !== 'docs:/');
	const match = docsItems.find((item) => pagePath.startsWith(item.href.slice('docs:'.length)));
	return match ? match.href : 'docs:/';
}

/** Each `<section id="…">`, named by its `data-hg-label` or else by the text of its first `<h2>`. */
function sectionsOf(html) {
	const tags = [...html.matchAll(/<section\b([^>]*)>/g)];
	const found = [];
	tags.forEach((tag, index) => {
		const id = /\bid="([^"]+)"/.exec(tag[1])?.[1];
		if (!id) return;
		const body = html.slice(tag.index + tag[0].length, tags[index + 1]?.index ?? html.length);
		const heading = /<h2\b[^>]*>([\s\S]*?)<\/h2>/.exec(body)?.[1];
		const short = /\bdata-hg-label="([^"]+)"/.exec(tag[1])?.[1];
		const label = (short ?? heading ?? '').replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim();
		if (label) found.push({ id, label: decodeEntities(label) });
	});
	return found;
}

function decodeEntities(text) {
	return text.replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'");
}

/** The page's sections from its rendered Markdown: each <h2 id> with the <h3 id>s after it. */
function headingsOf(html) {
	const main = /<main\b[\s\S]*<\/main>/.exec(html)?.[0] ?? '';
	const sections = [];
	for (const match of main.matchAll(/<h([23]) id="([^"]+)"[^>]*>([\s\S]*?)<\/h\1>/g)) {
		const label = decodeEntities(match[3].replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim());
		if (!label) continue;
		if (match[1] === '2') sections.push({ id: match[2], label, children: [] });
		else if (sections.length) sections[sections.length - 1].children.push({ id: match[2], label });
	}
	return sections;
}

const escapeHtml = (text) => text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

function drawPageSections(sections) {
	const item = (entry, inner = '') => `<li><a href="#${escapeHtml(entry.id)}">${escapeHtml(entry.label)}</a>${inner}</li>`;
	const items = sections
		.map((section) =>
			item(section, section.children.length ? `<ul>${section.children.map((child) => item(child)).join('')}</ul>` : ''),
		)
		.join('');
	return `<ul class="hg-page-sections" aria-label="On this page">${item({ id: '_top', label: 'Overview' })}${items}</ul>`;
}

const CURRENT_IN_SIDEBAR = /(<nav\b[^>]*aria-label="Main"[\s\S]*?<a\b[^>]*aria-current="page"[^>]*>[\s\S]*?<\/a>)/;
let nested = 0;

let stamped = 0;
for (const relPath of listFiles(DIST_DIR).filter((path) => path.endsWith('.html'))) {
	const file = join(DIST_DIR, relPath);
	let html = readFileSync(file, 'utf8');
	if (CURRENT_IN_SIDEBAR.test(html)) {
		const sections = headingsOf(html);
		if (sections.length >= 3) {
			html = html.replace(CURRENT_IN_SIDEBAR, (current) => current + drawPageSections(sections));
			writeFileSync(file, html);
			nested += 1;
		}
	}
	if (!html.includes('<!-- hg-')) continue;
	const pagePath = `/${relPath.replace(/index\.html$/, '')}`;
	// The standalone pages link the docs root-relative (`/guides/…`), as authors write them: put the
	// docs base in front before the chrome, whose links are already complete, is stamped in.
	html = html.replace(/(\s(?:href|src)=")(\/[^"]*)"/g, (_, attr, url) => `${attr}${baseLink(url)}"`);
	// `../../` from /docs/<page>/ means the website's root, so `../../` is its home and `../../bbs/` its
	// BBS: spell each out on this build's own site origin, so it is right in a local build, in production,
	// and in a release's frozen copy (one level deeper, spec §10.6).
	html = html.replace(/(\shref=")\.\.\/\.\.\/([^"]*)"/g, (_, attr, rest) => `${attr}${API_ORIGIN}/${rest}"`);
	const hasContents = html.includes('<!-- hg-contents -->');
	html = html.replace('<!-- hg-chrome-head -->', () => headFor(html, pagePath));
	html = html.replace(
		'<!-- hg-header -->',
		withVersionPill(drawTheHeader(NAV, ORIGINS, 'docs', { menu: hasContents ? 'ours' : 'none', current: currentItem(pagePath) }), pagePath),
	);
	html = html.replace('<!-- hg-footer -->', drawTheFooter(NAV, ORIGINS, 'docs'));
	if (hasContents) {
		const sections = sectionsOf(html);
		if (sections.length === 0) throw new Error(`chrome.mjs: ${pagePath} asks for contents but has no <section id> with an <h2>`);
		html = html.replace('<!-- hg-contents -->', drawTheContents(sections));
	}
	const left = html.match(/<!-- hg-[a-z-]+ -->/);
	if (left) throw new Error(`chrome.mjs: ${pagePath} still has ${left[0]}`);
	writeFileSync(file, html);
	stamped += 1;
}
console.log(`chrome.mjs: ${DOCS_BASE ? 'chrome files left to the website' : 'chrome files copied'}, ${stamped} standalone pages stamped, sections nested in the sidebar on ${nested} docs pages`);
