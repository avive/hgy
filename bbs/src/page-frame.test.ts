// The page around the monitor and the monitor's fixed frame (design doc 22
// §6.2, §6.7, §9; §13 tests 54, 56 and 67; founder, 20 December 16:37: the
// page never scrolls, nothing scrolls inside the monitor, and the BBS page
// has no site footer). The page's own stylesheets are read as text; the
// chrome step of `vite.config.ts` runs over `index.html` as the build runs
// it, and over the built `dist/index.html` when a build is there.

import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { drawThePage } from "../vite.config.ts";

const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");
const BBS_CSS = read("./bbs.css");
const POST_CSS = read("./post-screens.css");

/** The declarations of the first rule whose selector is exactly `selector`. */
function rule(css: string, selector: string): string {
  const start = css.indexOf(`\n${selector} {`);
  assert.ok(start >= 0, `${selector} has a rule`);
  return css.slice(start, css.indexOf("}", start));
}

/** The shared header once, and no site footer. */
function headerAndNoFooter(html: string, what: string) {
  assert.equal(html.match(/<header class="hg-header" data-hg-chrome="header">/g)?.length, 1, `${what}: one shared header`);
  assert.doesNotMatch(html, /<footer|data-hg-chrome="footer"|hg-footer/, `${what}: no site footer`);
  assert.doesNotMatch(html, /<!--hg-/, `${what}: every marker drawn`);
}

test("54: the page never scrolls: html and body are the window, hidden overflow and no overscroll, and the page has the header and no footer", () => {
  for (const selector of ["html", "body"]) {
    const block = rule(BBS_CSS, selector);
    assert.match(block, /overflow: hidden;/, selector);
    assert.match(block, /overscroll-behavior: none;/, selector);
  }
  assert.match(rule(BBS_CSS, "body"), /height: 100dvh;/);
  assert.doesNotMatch(rule(BBS_CSS, "body"), /min-height/);
  // The visible heading is for screen readers only now.
  assert.match(rule(BBS_CSS, ".bbs-display"), /clip-path: inset\(50%\);/);

  const source = read("../index.html");
  assert.doesNotMatch(source, /hg-footer/, "index.html has no footer marker");
  headerAndNoFooter(drawThePage(source), "the chrome step");
});

test("54: the built dist/index.html has the shared header and no site footer", (t) => {
  const built = new URL("../dist/index.html", import.meta.url);
  if (!existsSync(built)) {
    t.skip("no build yet: npm run build");
    return;
  }
  headerAndNoFooter(readFileSync(built, "utf8"), "dist/index.html");
});

test("56: a fixed frame: the monitor is its rows tall, only the body's viewport changes, clipped with no scrollbar, and nothing is sticky", () => {
  const monitor = rule(BBS_CSS, ".bbs-monitor");
  assert.match(monitor, /height: calc\(var\(--rows, 24\) \* var\(--row\)\);/);
  assert.doesNotMatch(monitor, /min-height/);
  assert.match(monitor, /touch-action: pinch-zoom;/);
  const viewport = rule(BBS_CSS, ".bbs-viewport");
  assert.match(viewport, /overflow: clip;/);
  assert.match(rule(BBS_CSS, ".bbs-body"), /min-height: 0;/);
  for (const css of [BBS_CSS, POST_CSS]) {
    assert.doesNotMatch(css, /position: sticky/);
    assert.doesNotMatch(css, /overflow(-[xy])?: (auto|scroll)/);
    assert.doesNotMatch(css, /scrollbar-/);
  }
  // The pager's turns are at least 24 px, as every target is.
  assert.match(rule(BBS_CSS, ".bbs-pager-turn"), /min-height: max\(24px, var\(--row\)\);/);
});

test("67: a code block's long line wraps, each row it wraps onto marked ↳ two columns in, and never scrolls sideways", () => {
  const code = rule(POST_CSS, ".bbs-monitor .bbs-post-code");
  assert.match(code, /white-space: pre-wrap;/);
  assert.match(code, /overflow-wrap: anywhere;/);
  assert.match(code, /padding-inline-start: calc\(2 \* var\(--col\)\);/);
  assert.match(code, /text-indent: calc\(-2 \* var\(--col\)\);/);
  // The mark is drawn, not text: no screen reader reads it, no copy takes it.
  const mark = rule(POST_CSS, ".bbs-monitor .bbs-post-code::before");
  assert.match(mark, /content: "";/);
  assert.match(mark, /top: var\(--row\);/);
  assert.match(mark, /repeat-y;/);
  assert.doesNotMatch(rule(POST_CSS, ".bbs-monitor .bbs-post-code-block"), /overflow/);
});
