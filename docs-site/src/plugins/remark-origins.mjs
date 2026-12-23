// Replaces the %DOCS_ORIGIN% / %API_ORIGIN% / %X402_NETWORK% tokens (site.config.mjs TOKENS) in rendered Markdown (text, code, links, raw HTML),
// and puts the docs base (/docs, spec §2.0) in front of root-relative links, which authors write
// without it (`/guides/boards/`). The Markdown twins get the same treatment in scripts/agent-layer.mjs.
import { DOCS_BASE, NO_RELEASE_YET, RELEASE_HISTORY_HEADER, isDroppedChangelogLink, releaseHistoryRows, replaceTokens } from '../../site.config.mjs';

/** `/x/` → `/docs/x/` for a docs-internal link; full URLs, anchors, `//host` and /chrome/ stay. */
export function baseLink(url) {
	if (!DOCS_BASE || !url.startsWith('/') || url.startsWith('//')) return url;
	if (url === DOCS_BASE || url.startsWith(`${DOCS_BASE}/`) || url.startsWith('/chrome/')) return url;
	return `${DOCS_BASE}${url}`;
}

/** The release history table (spec §10.5) as mdast, for a paragraph that is only `%RELEASE_HISTORY%`. */
function releaseHistoryNode() {
	const rows = releaseHistoryRows();
	if (rows.length === 0) return { type: 'paragraph', children: [{ type: 'text', value: NO_RELEASE_YET }] };
	const cell = (c) => ({ type: 'tableCell', children: [c.url ? { type: 'link', url: c.url, children: [{ type: 'text', value: c.text }] } : { type: 'text', value: c.text }] });
	return {
		type: 'table',
		align: RELEASE_HISTORY_HEADER.map(() => null),
		children: [RELEASE_HISTORY_HEADER.map((text) => ({ text })), ...rows].map((r) => ({ type: 'tableRow', children: r.map(cell) })),
	};
}
const isReleaseHistory = (node) =>
	node.type === 'paragraph' && node.children?.length === 1 && node.children[0].type === 'text' && node.children[0].value.trim() === '%RELEASE_HISTORY%';

/** Removes ` ([changelog](…))` where the changelog no longer holds the release's entries. */
function dropOldChangelogLinks(children) {
	for (let i = children.length - 2; i > 0; i -= 1) {
		const [before, link, after] = [children[i - 1], children[i], children[i + 1]];
		if (link.type !== 'link' || !isDroppedChangelogLink(link.url) || !before.value?.endsWith(' (') || !after.value?.startsWith(')')) continue;
		before.value = before.value.slice(0, -2);
		after.value = after.value.slice(1);
		children.splice(i, 1);
	}
}

export default function remarkOrigins() {
	const walk = (node) => {
		if (Array.isArray(node.children)) dropOldChangelogLinks(node.children);
		if (Array.isArray(node.children)) node.children = node.children.map((child) => (isReleaseHistory(child) ? releaseHistoryNode() : child));
		if (typeof node.value === 'string') {
			node.value = replaceTokens(node.value);
			if (node.type === 'html') node.value = node.value.replace(/(\s(?:href|src)=")(\/[^"]*)"/g, (_, attr, url) => `${attr}${baseLink(url)}"`);
		}
		if (typeof node.url === 'string') node.url = baseLink(replaceTokens(node.url));
		if (Array.isArray(node.children)) node.children.forEach(walk);
	};
	return (tree) => walk(tree);
}
