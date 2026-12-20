// THE SCREEN PAGER (design doc 22 §6.2, §7; founder, 20 December 16:37: "it
// is really annoying that the page itself on bbs scrolls", "it is confusing
// with internal scrolling"). Nothing scrolls: not the page, and not inside
// the monitor. The monitor holds one screenful, as a 1987 board did, and a
// long screen turns page by page with a `-- MORE --` prompt.
//
// This file is the arithmetic, apart from the page, so `node --test` drives
// it; `pager-view.tsx` measures the screen and carries a turn out.
// - A page break falls between whole text rows, never through one, and
//   never through an unbreakable box (a list item, a command, a picture);
//   the next page repeats the last row, one row of overlap.
// - The wheel turns one page a gesture: its deltas add up, and a gesture
//   ends after 250 ms without a wheel event, so a trackpad's fling is one.
// - A vertical swipe turns one page.
//
// Positions are CSS px from the top of the screen's content.

/** A text row, or a box a break must not cut, as the screen draws it. */
export interface Span {
  top: number;
  bottom: number;
}

/** One screenful: the content from `start` to `end` shows; below `end`, a
 *  row the page can't hold whole is hidden until the next page. */
export interface Page {
  start: number;
  end: number;
}

/** Half a CSS px: what rounding leaves between rows that touch. */
const EPS = 0.5;

/** The screen's pages, in a viewport `height` px tall, with rows `row` px
 *  tall. A screen that fits is one page. */
export function pageBreaks(spans: readonly Span[], height: number, row: number): Page[] {
  const boxes = spans.filter((span) => span.bottom - span.top >= 1).sort((a, b) => a.top - b.top || a.bottom - b.bottom);
  const last = boxes.reduce((low, span) => Math.max(low, span.bottom), 0);
  if (!(height > 0) || last <= height + EPS) return [{ start: 0, end: Math.max(0, height) }];
  const step = Math.max(1, row);
  const pages: Page[] = [];
  let start = 0;
  // Every page moves on by at least a row, so this ends; the guard is for a
  // screen no one could read anyway.
  for (let guard = 0; guard < 10_000; guard++) {
    const limit = start + height;
    if (last <= limit + EPS) {
      pages.push({ start, end: limit });
      break;
    }
    const near = boxes.filter((span) => span.top < limit - EPS && span.bottom > start + EPS);
    const end = cutAt(near, start, limit, step);
    pages.push({ start, end });
    start = nextStart(near, start, end, step, height);
  }
  return pages;
}

/** How many boxes a cut at `at` runs through. */
const through = (boxes: readonly Span[], at: number) => boxes.filter((span) => span.top < at - EPS && span.bottom > at + EPS).length;

/** Where the page ends: the lowest place within it that cuts through no box;
 *  failing that (columns whose rows don't line up, a box taller than the
 *  page), the one that cuts through the fewest, lowest first. */
function cutAt(boxes: readonly Span[], start: number, limit: number, row: number): number {
  const candidates = new Set<number>([limit]);
  for (const span of boxes) {
    if (span.bottom <= limit + EPS) candidates.add(Math.min(limit, span.bottom));
    if (span.top > start + EPS) candidates.add(span.top);
  }
  let best = limit;
  let fewest = Infinity;
  for (const at of candidates) {
    if (at < start + row - EPS) continue;
    const cuts = through(boxes, at);
    if (cuts < fewest || (cuts === fewest && at > best)) {
      best = at;
      fewest = cuts;
    }
  }
  return best;
}

/** Where the next page starts: at the top of the page's last row, so that
 *  row shows again, and never below a box the cut ran through. */
function nextStart(boxes: readonly Span[], start: number, end: number, row: number, height: number): number {
  let next = end;
  for (const span of boxes) {
    if (span.top >= end - EPS) continue;
    if (span.bottom > end - row + EPS) next = Math.min(next, span.top);
  }
  // A box taller than a page can't be repeated whole: the next page goes on
  // from the cut instead, and always moves on.
  if (next <= start + EPS) next = end > start + EPS ? end : start + height;
  return next;
}

/** The page whose start is the last at or above `y`: where a place in the
 *  content is when the screen is turned to it. */
export function pageAt(pages: readonly Page[], y: number): number {
  let found = 0;
  pages.forEach((page, index) => {
    if (page.start <= y + EPS) found = index;
  });
  return found;
}

/** The page to show a box from `top` to `bottom` whole: the current one if
 *  it does, else the first that does, else the one where it starts. */
export function pageShowing(pages: readonly Page[], top: number, bottom: number, current: number): number {
  const whole = (page: Page | undefined) => page !== undefined && page.start <= top + EPS && page.end >= bottom - EPS;
  if (whole(pages[current])) return current;
  const first = pages.findIndex(whole);
  return first >= 0 ? first : pageAt(pages, top);
}

/** The page a turn lands on, within the screen's pages. */
export type Turn = "next" | "prev" | "first" | "last";

export function turnTo(to: Turn, current: number, count: number): number {
  const last = Math.max(0, count - 1);
  if (to === "first") return 0;
  if (to === "last") return last;
  return Math.max(0, Math.min(last, current + (to === "next" ? 1 : -1)));
}

// ---- The wheel and touch ----

/** A wheel gesture ends after this long without a wheel event. */
export const WHEEL_QUIET_MS = 250;
/** The deltas a gesture adds up to before it turns the page. */
export const WHEEL_STEP_PX = 30;
/** A swipe this long, mostly up or down, turns the page. */
export const SWIPE_PX = 40;

export interface Wheel {
  /** The gesture's deltas so far, in CSS px, down positive. */
  sum: number;
  /** Whether this gesture has turned its one page. */
  turned: boolean;
  /** The last wheel event's time. */
  at: number;
}

export const WHEEL_AT_REST: Wheel = { sum: 0, turned: false, at: -Infinity };

/** One wheel event: the gesture it belongs to, and the turn it makes (1 the
 *  next page, -1 the previous, 0 none). */
export function wheel(state: Wheel, deltaPx: number, now: number): { state: Wheel; turn: -1 | 0 | 1 } {
  const fresh = now - state.at > WHEEL_QUIET_MS;
  const sum = (fresh ? 0 : state.sum) + deltaPx;
  const turned = fresh ? false : state.turned;
  if (!turned && Math.abs(sum) >= WHEEL_STEP_PX) return { state: { sum, turned: true, at: now }, turn: sum > 0 ? 1 : -1 };
  return { state: { sum, turned, at: now }, turn: 0 };
}

/** A finger's move from touch to lift: up turns to the next page, as
 *  scrolling down would; down to the previous; sideways or short, none. */
export function swipe(dx: number, dy: number): -1 | 0 | 1 {
  if (Math.abs(dy) < SWIPE_PX || Math.abs(dy) <= Math.abs(dx)) return 0;
  return dy < 0 ? 1 : -1;
}

// ---- The words ----

/** The prompt in the frame: `-- MORE --  PAGE 2 OF 5`, `-- END --` on the
 *  last page, shorter at 40 columns so the turns fit beside it; nothing on a
 *  screen that fits. */
export function pagerWords(index: number, count: number, columns: 40 | 80): string | null {
  if (count <= 1) return null;
  const mark = index >= count - 1 ? "-- END --" : "-- MORE --";
  return columns === 40 ? `${mark} ${index + 1} OF ${count}` : `${mark}  PAGE ${index + 1} OF ${count}`;
}
