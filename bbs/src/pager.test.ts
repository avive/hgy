// The screen pager (design doc 22 §6.2, §7; §13 tests 54 to 66; founder,
// 20 December 16:37: nothing scrolls): the monitor fits the window, page
// breaks fall between whole rows with one row of overlap, the keys, the
// wheel and touch turn pages, focus turns to its page, a resize keeps the
// visitor's place, and the frame's pager row. The controller runs here over
// stand-ins for the monitor's elements, with the browser's own geometry
// replaced by rows the test lays out.

import "../tools/test-hooks.ts";
import assert from "node:assert/strict";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { coveredCharacters } from "../tools/apple-glyphs.ts";
import { decideKey, type KeyInput } from "./keys.ts";
import {
  SWIPE_PX,
  WHEEL_AT_REST,
  WHEEL_QUIET_MS,
  WHEEL_STEP_PX,
  pageAt,
  pageBreaks,
  pageShowing,
  pagerWords,
  swipe,
  turnTo,
  wheel,
  type Span,
} from "./pager.ts";
import { FULL_ROWS, MIN_ROWS, ROOMY_ROWS, monitorSize } from "./sizing.ts";

// ---- Stand-ins for the browser ----

/** A rect at `top`, `height` tall, in the viewport's coordinates. */
const rect = (top: number, height: number) => ({ top, bottom: top + height, left: 0, right: 100, width: 100, height, x: 0, y: top });

type Listener = (event: unknown) => void;

class FakeElement {
  style: Record<string, string> = {};
  clientHeight = 0;
  hovered = false;
  isConnected = true;
  /** Where it sits in the content, for the elements of a screen. */
  at: Span = { top: 0, bottom: 0 };
  readonly listeners = new Map<string, Listener[]>();
  readonly owner: () => number;
  constructor(owner: () => number = () => 0) {
    this.owner = owner;
  }
  addEventListener(type: string, listener: Listener) {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), listener]);
  }
  removeEventListener(type: string, listener: Listener) {
    this.listeners.set(
      type,
      (this.listeners.get(type) ?? []).filter((one) => one !== listener),
    );
  }
  fire(type: string, event: Record<string, unknown> = {}) {
    let prevented = false;
    const full = { preventDefault: () => (prevented = true), ...event };
    for (const listener of this.listeners.get(type) ?? []) listener(full);
    return prevented;
  }
  /** An element of the screen: its place moves with the content's shift. */
  getBoundingClientRect() {
    const top = this.owner();
    return rect(top + this.at.top, this.at.bottom - this.at.top);
  }
  getClientRects() {
    return [this.getBoundingClientRect()];
  }
  matches(selector: string) {
    return selector === ":hover" ? this.hovered : false;
  }
  closest() {
    return null;
  }
  /** A button, which `Space` presses natively. */
  isButton = false;
  /** Clicks, as a command or a native press would make them. */
  clicks = 0;
  click() {
    this.clicks += 1;
  }
  focus() {
    (globalThis as unknown as { document: { activeElement: unknown } }).document.activeElement = this;
  }
  /** For the content: the screen's elements inside it. */
  inside: FakeElement[] = [];
  contains(other: unknown) {
    return other === this || this.inside.includes(other as FakeElement);
  }
  querySelector() {
    return null;
  }
}

/** The content's shift, from the `translateY` the pager sets. */
const shiftOf = (content: FakeElement) => {
  const match = /translateY\((-?[\d.]+)px\)/.exec(content.style.transform ?? "");
  return match ? Number(match[1]) : 0;
};

/** A screen of `rows` (each a span in the content), in a viewport `height`
 *  px tall, and the pager over it. */
function screen(rows: Span[], height: number, options: { whole?: Span[]; now?: () => number } = {}) {
  const viewport = new FakeElement();
  viewport.clientHeight = height;
  const content = new FakeElement();
  const contentTop = () => shiftOf(content);
  content.getBoundingClientRect = () => rect(contentTop(), 1_000);
  const monitor = new FakeElement();
  const elements = rows.map((span) => {
    const element = new FakeElement(contentTop);
    element.at = span;
    return element;
  });
  const whole = (options.whole ?? []).map((span) => {
    const element = new FakeElement(contentTop);
    element.at = span;
    return element;
  });
  const texts = elements.map((element) => ({ nodeValue: "TEXT", parentElement: element }));
  (content as unknown as { querySelectorAll: () => FakeElement[] }).querySelectorAll = () => whole;
  content.inside = [...elements, ...whole];
  Object.assign(globalThis, {
    document: {
      activeElement: null as unknown,
      createTreeWalker: () => {
        let at = -1;
        return { nextNode: () => texts[++at] ?? null };
      },
      createRange: () => {
        let node: (typeof texts)[number] | null = null;
        return {
          selectNodeContents: (next: (typeof texts)[number]) => (node = next),
          getClientRects: () => (node ? node.parentElement.getClientRects() : []),
        };
      },
    },
  });
  const seen: { index: number; count: number }[] = [];
  const pager = createPagerController(
    { viewport, content, monitor } as unknown as Parts,
    (index, count) => seen.push({ index, count }),
    options.now,
  );
  pager.setRow(24);
  const last = () => seen[seen.length - 1]!;
  return { pager, viewport, content, monitor, elements, whole, seen, last };
}

/** `n` text rows of 24 px from the top. */
const textRows = (n: number, row = 24): Span[] => Array.from({ length: n }, (_, i) => ({ top: i * row, bottom: (i + 1) * row }));

// The browser globals the controller and `motion.ts` reach for.
let frames: ((now: number) => void)[] = [];
let reduced = true;
const windowListeners = new Map<string, Listener[]>();
Object.assign(globalThis, {
  Element: FakeElement,
  NodeFilter: { SHOW_TEXT: 4 },
  window: {
    devicePixelRatio: 1,
    addEventListener: (type: string, listener: Listener) => windowListeners.set(type, [...(windowListeners.get(type) ?? []), listener]),
  },
  matchMedia: () => ({ matches: reduced }),
  requestAnimationFrame: (callback: (now: number) => void) => frames.push(callback),
  cancelAnimationFrame: () => undefined,
});

const { PagerBar, createPagerController } = await import("./pager-view.tsx");
type Parts = import("./pager-view.tsx").Parts;

// ---- Test 54: the page never scrolls; no site footer ----
// (in `page-frame.test.ts`, with the frame's CSS)

// ---- Test 55: the monitor's rows ----

test("55: the monitor's rows follow from the room's height, with the largest 80-column dots that leave the screen about 30 rows", () => {
  // The room under the header (64 px) and the page's margins (16 px).
  const room = (height: number) => height - 64 - 16;
  // A tall window keeps 2 x 3 dots and 24 px rows.
  assert.deepEqual(monitorSize(1136, room(1200)), { columns: 80, dotWidth: 2, dotHeight: 3, rows: 46 });
  // 1,440 x 900: 1.5 x 2.25, 18 px rows.
  assert.deepEqual(monitorSize(1136, room(900)), { columns: 80, dotWidth: 1.5, dotHeight: 2.25, rows: 45 });
  // 1,280 x 800 and 1,366 x 768: 1.33 x 2, 16 px rows.
  assert.deepEqual(monitorSize(1136, room(800)), { columns: 80, dotWidth: 4 / 3, dotHeight: 2, rows: 45 });
  assert.deepEqual(monitorSize(1136, room(768)), { columns: 80, dotWidth: 4 / 3, dotHeight: 2, rows: 43 });
  for (const height of [900, 800, 768]) assert.ok(monitorSize(1136, room(height)).rows >= ROOMY_ROWS, `${height}`);
  // Shorter still: the smallest 80-column dots, 1.25 wide, and the screen
  // may page; never smaller (§13 test 42).
  assert.deepEqual(monitorSize(1136, 560), { columns: 80, dotWidth: 1.25, dotHeight: 1.875, rows: 37 });
  // 840 to 1,119 px wide never takes 2 x 3, which needs 1,120.
  assert.equal(monitorSize(1000, 2000).dotWidth, 1.5);
  // 390 x 844: 40 columns filling the width, rows from the height.
  const phone = monitorSize(374, 720);
  assert.equal(phone.columns, 40);
  assert.equal(phone.dotWidth, 374 / 280);
  assert.equal(phone.rows, Math.floor(720 / (8 * phone.dotWidth)));
  // A phone on its side: the dots shrink until 24 rows fit.
  const side = monitorSize(828, 318);
  assert.equal(side.columns, 40);
  assert.equal(side.rows, FULL_ROWS);
  assert.ok(side.dotHeight * 8 * FULL_ROWS <= 318);
  // Width alone, as before the height is known: §6.2's table, 24 rows.
  assert.deepEqual(monitorSize(1120), { columns: 80, dotWidth: 2, dotHeight: 3, rows: FULL_ROWS });
  assert.deepEqual(monitorSize(840), { columns: 80, dotWidth: 1.5, dotHeight: 2.25, rows: FULL_ROWS });
  // Too short for a frame: the monitor keeps its minimum, and the page clips.
  assert.equal(monitorSize(1136, 100).rows, MIN_ROWS);
});

// ---- Test 57: whole rows, one row of overlap ----

test("57: page breaks fall between whole text rows, and each page repeats the last row of the one before", () => {
  const pages = pageBreaks(textRows(30), 240, 24);
  assert.deepEqual(pages, [
    { start: 0, end: 240 },
    { start: 216, end: 456 },
    { start: 432, end: 672 },
    { start: 648, end: 888 },
  ]);
  // A row the page can't hold whole waits for the next page: a 30 px
  // command after nine rows ends the page at 216, under the ninth row.
  const rows = [...textRows(9), { top: 216, bottom: 246 }, ...textRows(10).map((span) => ({ top: span.top + 246, bottom: span.bottom + 246 }))];
  const cut = pageBreaks(rows, 240, 24);
  assert.equal(cut[0]!.end, 216);
  assert.equal(cut[1]!.start, 192);
  for (const page of cut) {
    for (const span of rows) assert.ok(!(span.top < page.end - 0.5 && span.bottom > page.end + 0.5) || page === cut[cut.length - 1], "no row is cut");
  }
});

// ---- Test 58: unbreakable boxes ----

test("58: a break never cuts a list item, a command or a picture, and a box taller than the page still moves on", () => {
  // Items two rows tall, from 0: the break falls between items.
  const items = Array.from({ length: 12 }, (_, i) => ({ top: i * 48, bottom: (i + 1) * 48 }));
  const rows = [...textRows(24), ...items];
  const pages = pageBreaks(rows, 250, 24);
  for (const page of pages.slice(0, -1)) {
    assert.equal(page.end % 48, 0, `page ending at ${page.end} ends between items`);
  }
  // The overlap repeats the last item whole.
  assert.equal(pages[1]!.start, pages[0]!.end - 48);
  // One picture taller than the page: the pages still move on to the end.
  const tall = pageBreaks([{ top: 0, bottom: 1000 }, { top: 1000, bottom: 1024 }], 240, 24);
  assert.ok(tall.length > 1);
  tall.slice(1).forEach((page, i) => assert.ok(page.start > tall[i]!.start, "each page moves on"));
  assert.ok(tall[tall.length - 1]!.end >= 1024);
});

// ---- Test 59: the pager's row ----

test("59: a screen that fits shows no prompt; a long one shows -- MORE -- with PREV and MORE buttons, their keys and a live line", () => {
  assert.equal(pageBreaks(textRows(10), 240, 24).length, 1);
  assert.equal(pagerWords(0, 1, 80), null);
  assert.equal(pagerWords(1, 5, 80), "-- MORE --  PAGE 2 OF 5");
  assert.equal(pagerWords(4, 5, 80), "-- END --  PAGE 5 OF 5");
  assert.equal(pagerWords(1, 5, 40), "-- MORE -- 2 OF 5");
  // At 40 columns the words and both turns fit in 38 columns.
  assert.ok(`${pagerWords(10, 12, 40)}  \u25c2 PREV  MORE \u25b8`.length <= 38);

  const one = renderToStaticMarkup(createElement(PagerBar, { pager: { index: 0, count: 1, turn: () => undefined, hides: () => false }, columns: 80 }));
  assert.doesNotMatch(one, /MORE|<button/);
  assert.match(one, /aria-live="polite"/);

  const markup = renderToStaticMarkup(createElement(PagerBar, { pager: { index: 1, count: 5, turn: () => undefined, hides: () => false }, columns: 80 }));
  assert.match(markup, /-- MORE --  PAGE 2 OF 5/);
  assert.match(markup, /<button type="button" class="bbs-pager-turn" aria-keyshortcuts="Shift\+Space PageUp">/);
  assert.match(markup, /<button type="button" class="bbs-pager-turn" aria-keyshortcuts="Space PageDown">/);
  assert.match(markup, /<p class="bbs-sr" aria-live="polite">Page 2 of 5<\/p>/);
  // The marks are decoration; the words name the buttons.
  assert.match(markup, /<span class="bbs-key" aria-hidden="true">\u25c2 <\/span>PREV/);
  assert.match(markup, /MORE<span class="bbs-key" aria-hidden="true"> \u25b8<\/span>/);
  // The first page can't go back, the last can't go on.
  const first = renderToStaticMarkup(createElement(PagerBar, { pager: { index: 0, count: 5, turn: () => undefined, hides: () => false }, columns: 80 }));
  assert.match(first, /aria-keyshortcuts="Shift\+Space PageUp" disabled=""/);
  const last = renderToStaticMarkup(createElement(PagerBar, { pager: { index: 4, count: 5, turn: () => undefined, hides: () => false }, columns: 80 }));
  assert.match(last, /aria-keyshortcuts="Space PageDown" disabled=""/);
  // Both marks are in the font.
  for (const mark of ["\u25c2", "\u25b8"]) assert.ok(coveredCharacters().has(mark), mark);
});

// ---- Test 60: keys ----

const key = (key: string, more: Partial<KeyInput> = {}) =>
  decideKey({ key, repeat: false, ctrlKey: false, metaKey: false, altKey: false, zone: "page", commandsOn: true, screenKind: "reading", ...more });

test("60: Space and PageDown turn on, Shift+Space and PageUp back, Home and End to the ends; arrows page a reading screen; N and P stay data paging", () => {
  assert.deepEqual(key(" "), { kind: "page", to: "next" });
  assert.deepEqual(key("PageDown"), { kind: "page", to: "next" });
  assert.deepEqual(key(" ", { shiftKey: true }), { kind: "page", to: "prev" });
  // On a focused button `Space` presses it, as on any page.
  assert.deepEqual(key(" ", { onButton: true }), { kind: "none" });
  assert.deepEqual(key("PageDown", { onButton: true }), { kind: "page", to: "next" });
  assert.deepEqual(key("PageUp"), { kind: "page", to: "prev" });
  assert.deepEqual(key("Home"), { kind: "page", to: "first" });
  assert.deepEqual(key("End"), { kind: "page", to: "last" });
  // A reading screen pages on the arrows; a list moves its highlight.
  assert.deepEqual(key("ArrowDown"), { kind: "page", to: "next" });
  assert.deepEqual(key("ArrowUp"), { kind: "page", to: "prev" });
  assert.deepEqual(key("ArrowDown", { screenKind: "list" }), { kind: "move", step: 1 });
  assert.deepEqual(key("PageDown", { screenKind: "list" }), { kind: "page", to: "next" });
  // (N)EXT and (P)REV page a list's data: letters, as before.
  assert.deepEqual(key("n", { screenKind: "list" }), { kind: "command", key: "n" });
  assert.deepEqual(key("p", { screenKind: "list" }), { kind: "command", key: "p" });
  // The pager's keys repeat, and work with single-key commands off; never in
  // an input, the site's header or with a modifier.
  assert.deepEqual(key("PageDown", { repeat: true }), { kind: "page", to: "next" });
  assert.deepEqual(key(" ", { commandsOn: false }), { kind: "page", to: "next" });
  assert.deepEqual(key("n", { commandsOn: false }), { kind: "none" });
  assert.deepEqual(key(" ", { zone: "input" }), { kind: "none" });
  assert.deepEqual(key("Home", { zone: "input" }), { kind: "none" });
  assert.deepEqual(key("PageDown", { zone: "header" }), { kind: "none" });
  assert.deepEqual(key(" ", { ctrlKey: true }), { kind: "none" });
  // The turns stop at the first and last pages.
  assert.equal(turnTo("next", 4, 5), 4);
  assert.equal(turnTo("prev", 0, 5), 0);
  assert.equal(turnTo("last", 0, 5), 4);
  assert.equal(turnTo("first", 3, 5), 0);
});

// ---- Test 61: focus ----

test("61: focus moving to a part of the screen off the page turns to the page that shows it whole; the pointer's own focus never does", () => {
  const pages = pageBreaks(textRows(30), 240, 24);
  assert.equal(pageShowing(pages, 480, 504, 0), 2);
  // Already whole on the page showing: no turn, even in the overlap.
  assert.equal(pageShowing(pages, 216, 240, 0), 0);
  assert.equal(pageShowing(pages, 216, 240, 1), 1);

  const { content, elements, last } = screen(textRows(30), 240);
  content.fire("focusin", { target: elements[20] });
  assert.equal(last().index, 2);
  assert.equal(content.style.transform, "translateY(-432px)");
  // Hovering or clicking gave the focus: the page stays.
  elements[1]!.hovered = true;
  content.fire("focusin", { target: elements[1] });
  assert.equal(last().index, 2);
  elements[1]!.hovered = false;
  content.fire("focusin", { target: elements[1] });
  assert.equal(last().index, 0);
});

// ---- Test 62: the wheel ----

test("62: a wheel gesture turns one page however many events its fling sends; a 250 ms pause starts the next", () => {
  // The arithmetic: deltas add up to a turn, once a gesture.
  let state = WHEEL_AT_REST;
  const turns: number[] = [];
  for (let t = 0; t < 1_500; t += 16) {
    const step = wheel(state, 12, t);
    state = step.state;
    if (step.turn) turns.push(step.turn);
  }
  assert.deepEqual(turns, [1]);
  assert.equal(wheel(state, 12, 1_500 + WHEEL_QUIET_MS + 1).turn, 0, "a small delta alone doesn't turn");
  assert.equal(wheel(state, WHEEL_STEP_PX, 1_500 + WHEEL_QUIET_MS + 1).turn, 1);
  assert.equal(wheel(WHEEL_AT_REST, -WHEEL_STEP_PX, 0).turn, -1);

  // Over the monitor: prevented, so the page never scrolls; Ctrl is zoom.
  let now = 0;
  const { monitor, last } = screen(textRows(60), 240, { now: () => now });
  for (let i = 0; i < 40; i++) {
    now += 16;
    assert.equal(monitor.fire("wheel", { deltaY: 40, deltaMode: 0, ctrlKey: false }), true);
  }
  assert.equal(last().index, 1);
  now += WHEEL_QUIET_MS + 10;
  monitor.fire("wheel", { deltaY: 3, deltaMode: 1, ctrlKey: false });
  assert.equal(last().index, 2, "a line-mode delta counts in rows");
  now += WHEEL_QUIET_MS + 10;
  assert.equal(monitor.fire("wheel", { deltaY: 100, deltaMode: 0, ctrlKey: true }), false);
  assert.equal(last().index, 2);
});

// ---- Test 63: touch ----

test("63: a vertical swipe turns one page; a sideways or short one doesn't, and a move past the slop is the page's, not the browser's", () => {
  assert.equal(swipe(0, -SWIPE_PX), 1);
  assert.equal(swipe(0, SWIPE_PX), -1);
  assert.equal(swipe(0, SWIPE_PX - 1), 0);
  assert.equal(swipe(80, -60), 0);

  const { monitor, last } = screen(textRows(60), 240);
  const finger = (x: number, y: number) => ({ clientX: x, clientY: y });
  monitor.fire("touchstart", { touches: [finger(10, 400)] });
  assert.equal(monitor.fire("touchmove", { touches: [finger(10, 395)], cancelable: true }), false, "a tap's jitter is left alone");
  assert.equal(monitor.fire("touchmove", { touches: [finger(10, 330)], cancelable: true }), true);
  monitor.fire("touchend", { changedTouches: [finger(10, 300)] });
  assert.equal(last().index, 1);
  monitor.fire("touchstart", { touches: [finger(10, 300)] });
  monitor.fire("touchend", { changedTouches: [finger(10, 400)] });
  assert.equal(last().index, 0);
  monitor.fire("touchstart", { touches: [finger(10, 300)] });
  monitor.fire("touchend", { changedTouches: [finger(200, 280)] });
  assert.equal(last().index, 0, "sideways");
});

// ---- Test 64: resize and new data ----

test("64: a new layout keeps the visitor on the page that holds what was at the top; new data that replaced it starts at page 1", () => {
  assert.equal(pageAt(pageBreaks(textRows(30), 240, 24), 440), 2);

  const rows = textRows(30);
  const { pager, elements, viewport, last } = screen(rows, 240);
  pager.turn("next");
  pager.turn("next");
  assert.equal(last().index, 2);
  // The window narrows and every row wraps lower: the row that was at the
  // top, at 432, is now at 648, and the page that starts there shows.
  elements.forEach((element, i) => (element.at = { top: i * 36, bottom: i * 36 + 24 }));
  pager.measure();
  assert.equal(elements[18]!.getBoundingClientRect().top, 0, "the row that was at the top is at the top again");
  // The window grows taller: one page holds everything.
  viewport.clientHeight = 2_000;
  pager.measure();
  assert.deepEqual(last(), { index: 0, count: 1 });
  // New data (`(N)EXT`) replaced the row at the top: page 1.
  viewport.clientHeight = 240;
  pager.measure();
  pager.turn("last");
  assert.ok(last().index > 0);
  elements.forEach((element) => (element.isConnected = false));
  pager.measure();
  assert.equal(last().index, 0);
});

// ---- Test 65: opening a screen ----

test("65: opening a screen starts at page 1, at the content's top", () => {
  const { pager, content, viewport, last } = screen(textRows(30), 240);
  pager.turn("last");
  assert.equal(last().index, 3);
  assert.equal(content.style.transform, "translateY(-648px)");
  pager.reset();
  assert.deepEqual(last(), { index: 0, count: 4 });
  assert.equal(content.style.transform, "");
  // Its whole rows show; only the last row's blank bottom dot row is hidden,
  // where the next row's glow would show (a row of 24 px is 8 dots of 3).
  assert.equal(viewport.style.clipPath, "inset(0 0 3px 0)");
});

// ---- Test 66: the wipe ----

test("66: a turn wipes the body in row by row in 150 ms, a key finishes it at once, and reduced motion flips at once", () => {
  // Nine whole rows of 24 px and a 30 px command: page 1 shows 216 px,
  // less the blank bottom dot row of its last (3 px).
  const rows = [...textRows(9), { top: 216, bottom: 246 }, ...textRows(20).map((span) => ({ top: span.top + 246, bottom: span.bottom + 246 }))];
  reduced = true;
  frames = [];
  const still = screen(rows, 240);
  assert.equal(still.viewport.style.clipPath, "inset(0 0 27px 0)", "the row the page can't hold whole is hidden");
  still.pager.turn("next");
  assert.equal(frames.length, 0, "no frame under reduced motion");
  assert.equal(still.content.style.transform, "translateY(-192px)");

  reduced = false;
  const moving = screen(rows, 240);
  moving.pager.turn("next");
  assert.equal(moving.viewport.style.clipPath, "inset(0 0 240px 0)", "the new page starts blank");
  assert.ok(frames.length > 0);
  // A key during the wipe finishes it, and the key still acts.
  for (const listener of windowListeners.get("keydown") ?? []) listener({});
  const page = pageBreaks(rows, 240, 24)[1]!;
  const shown = page.end - page.start - 3;
  assert.equal(moving.viewport.style.clipPath, shown >= 240 ? "" : `inset(0 0 ${240 - shown}px 0)`);
  reduced = true;
});

// ---- Tests 69 and 70: a turn never leaves the keys on what no one sees ----

/** A board's screen: 30 rows, 4 pages of 240 px. Its (O)RDER button on the
 *  second row, a thread link on page 2, and its (N)EXT button, which reads
 *  the next 20 threads, on the last row. */
function board() {
  const s = screen(textRows(30), 240, { whole: [{ top: 24, bottom: 48 }, { top: 264, bottom: 288 }, { top: 696, bottom: 720 }] });
  const [order, link, next] = s.whole as [FakeElement, FakeElement, FakeElement];
  order.isButton = true;
  next.isButton = true;
  return { ...s, order, link, next };
}

const active = () => (globalThis as unknown as { document: { activeElement: unknown } }).document.activeElement;

/** What the shell does with a key (`app.tsx`): decides it from where the
 *  focus is and whether the page shows it, then turns the pager or runs a
 *  command; a key it leaves alone, the browser does, and the browser presses
 *  a focused button on `Space` or `Enter`. */
function press(s: ReturnType<typeof board>, key: string, shiftKey = false) {
  const focused = active() as FakeElement | null;
  const action = decideKey({
    key,
    shiftKey,
    repeat: false,
    ctrlKey: false,
    metaKey: false,
    altKey: false,
    zone: "page",
    commandsOn: true,
    screenKind: "list",
    onButton: focused?.isButton ?? false,
    offPage: s.pager.hides(focused as unknown as Element),
  });
  if (action.kind === "page") s.pager.turn(action.to);
  else if (action.kind === "command") (action.key === "n" ? s.next : s.order).click();
  else if (action.kind === "none" && (key === " " || key === "Enter") && focused?.isButton) focused.click();
  return action;
}

test("69: Tab to (N)EXT on the last screen, Home, then Space: the screen turns, and no data page is read", () => {
  const s = board();
  // Tab reaches (N)EXT, at the bottom: the pager turns to its page.
  s.next.focus();
  s.content.fire("focusin", { target: s.next });
  assert.equal(s.last().index, 3);
  // Home: the first screen. (N)EXT is off it, so the focus leaves it for the
  // body, the page's landmark.
  assert.deepEqual(press(s, "Home"), { kind: "page", to: "first" });
  assert.equal(s.last().index, 0);
  assert.equal(active(), s.viewport);
  // Space turns the screen; (N)EXT is never pressed, so no next 20 is read
  // and the data cursor stays where it was.
  assert.deepEqual(press(s, " "), { kind: "page", to: "next" });
  assert.equal(s.last().index, 1);
  assert.equal(s.next.clicks, 0);
  // The guard: a button left focused off the page (as a resize could leave
  // it) takes neither Space nor Enter; they turn the screen.
  s.next.focus();
  assert.equal(s.pager.hides(s.next as unknown as Element), true);
  assert.deepEqual(press(s, " "), { kind: "page", to: "next" });
  s.next.focus();
  assert.deepEqual(press(s, "Enter"), { kind: "page", to: "next" });
  assert.equal(s.next.clicks, 0);
  assert.deepEqual(decideKey({ key: " ", shiftKey: true, repeat: false, ctrlKey: false, metaKey: false, altKey: false, zone: "page", commandsOn: true, screenKind: "list", onButton: true, offPage: true }), { kind: "page", to: "prev" });
  // On its own page, Space presses the button, as on any page.
  assert.equal(s.last().index, 3);
  s.next.focus();
  assert.deepEqual(press(s, " "), { kind: "none" });
  assert.equal(s.next.clicks, 1);
});

test("70: (O)RDER focused, PageDown, then Space: the order is unchanged and the screen turns; Tab from the page's landmark starts on the page", () => {
  const s = board();
  s.order.focus();
  s.content.fire("focusin", { target: s.order });
  assert.equal(s.last().index, 0, "(O)RDER is on the first page");
  assert.deepEqual(press(s, "PageDown"), { kind: "page", to: "next" });
  assert.equal(active(), s.viewport, "the turn hid (O)RDER, so the focus left it");
  assert.deepEqual(press(s, " "), { kind: "page", to: "next" });
  assert.equal(s.last().index, 2);
  assert.equal(s.order.clicks, 0, "the sort never changed");
  // A turn that leaves the focused control on the page keeps the focus.
  s.pager.turn("first");
  s.order.focus();
  s.pager.turn("first");
  assert.equal(active(), s.order);
  // From the landmark, Tab goes to the first part of the screen the page
  // shows, not back to one off it.
  s.viewport.focus();
  s.pager.turn("next");
  assert.equal(s.last().index, 1);
  const prevented = s.viewport.fire("keydown", { key: "Tab", target: s.viewport, shiftKey: false });
  assert.equal(prevented, true);
  assert.equal(active(), s.link);
  // Focus in the frame (the pager's own buttons) stays where it is.
  const more = new FakeElement();
  more.focus();
  s.pager.turn("next");
  assert.equal(active(), more);
});
