// THE SCREEN PAGER ON THE MONITOR (design doc 22 §6.2, §7): the DOM side of
// `pager.ts`. The shell (`app.tsx`) calls `usePager` once, with the body's
// viewport, the content inside it and the monitor, and draws `PagerBar` in
// the frame's bottom.
//
// - The viewport is `overflow: clip`, so nothing in it can scroll; a page is
//   the content moved up by the page's start, with the row the page can't
//   hold whole clipped off its bottom. Everything stays in the DOM, so a
//   screen reader reads it all.
// - The page's breaks are measured from the rows the screen draws: each
//   text row, and each box a break must not cut (a list item, a link, a
//   command, a picture, a rule).
// - Opening a screen starts at page 1 (`resetKey`). A resize, or new data,
//   breaks the pages afresh and keeps the visitor on the page that holds
//   what was at the top.
// - Focus moving into a part of the screen off the page turns to its page;
//   focus the pointer gave, by hovering or clicking, never does.
// - The wheel and touch over the monitor never scroll the page: the wheel
//   turns a page a gesture, a vertical swipe turns one.
// - A turn wipes the body in at line speed in 150 ms; under reduced motion
//   it flips at once. A key, click or tap finishes it (`motion.ts`).

import { useCallback, useLayoutEffect, useMemo, useRef, useState, type RefObject } from "react";
import { motion, type Playing } from "./motion.ts";
import {
  WHEEL_AT_REST,
  pageAt,
  pageBreaks,
  pageShowing,
  pagerWords,
  swipe,
  turnTo,
  wheel,
  type Page,
  type Span,
  type Turn,
} from "./pager.ts";

export const WIPE_MS = 150;

/** What the frame shows of the pager, and its one action. */
export interface Pager {
  /** The page showing, from 0. */
  index: number;
  count: number;
  turn(to: Turn): void;
  /** True when `element` is part of the screen but not whole on the page
   *  showing; then `Space` and `Enter` on it turn the page (`keys.ts`). */
  hides(element: Element | null): boolean;
}

/** The boxes a break never cuts. A link, a button or a list item stands
 *  whole on one page; so does a picture. */
const WHOLE = "a[href], button, input, canvas, svg, img, .bbs-item, .bbs-rule, .bbs-art";

/** What the keyboard reaches in a screen, as the shell's arrows find it. */
const FOCUSABLE = "a[href], button:not([disabled]), input, [tabindex='0']";

/** A finger moves this far before the page takes the move from the browser. */
const TOUCH_SLOP_PX = 8;

export interface Parts {
  viewport: HTMLElement;
  content: HTMLElement;
  monitor: HTMLElement;
}

/** The pager over one monitor: it measures, turns and listens. Exported for
 *  the tests, which hand it stand-ins for the elements and the clock. */
export function createPagerController(
  parts: Parts,
  onView: (index: number, count: number) => void,
  now: () => number = () => performance.now(),
) {
  let pages: Page[] = [{ start: 0, end: 0 }];
  let index = 0;
  let height = 0;
  let row = 24;
  /** The element at the top of the page the visitor turned to, which a new
   *  layout keeps in view; null on page 1. */
  let anchor: Element | null = null;
  /** Each row's element and its top, from the last measure, in order. */
  let rows: { top: number; element: Element }[] = [];
  let wiping: Playing | null = null;
  let wheelState = WHEEL_AT_REST;
  let touch: { x: number; y: number } | null = null;
  let live = true;

  const contentTop = () => parts.content.getBoundingClientRect().top;

  /** The rows and unbreakable boxes the screen draws, from its top. */
  function collect(): Span[] {
    const top = contentTop();
    const spans: Span[] = [];
    const found: { top: number; element: Element }[] = [];
    const add = (rect: DOMRect, element: Element) => {
      if (rect.height < 1 || rect.width < 1) return;
      spans.push({ top: rect.top - top, bottom: rect.bottom - top });
      found.push({ top: rect.top - top, element });
    };
    const walker = document.createTreeWalker(parts.content, NodeFilter.SHOW_TEXT);
    const range = document.createRange();
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      const parent = node.parentElement;
      if (!parent || !node.nodeValue?.trim() || parent.closest(".bbs-sr")) continue;
      range.selectNodeContents(node);
      for (const rect of range.getClientRects()) add(rect, parent);
    }
    for (const element of parts.content.querySelectorAll(WHOLE)) {
      if (element.closest(".bbs-sr")) continue;
      for (const rect of element.getClientRects()) add(rect, element);
    }
    rows = found.sort((a, b) => a.top - b.top);
    return spans;
  }

  /** The viewport's bottom hidden from `shown` px down. */
  function clipTo(shown: number): void {
    const hide = Math.max(0, height - shown);
    parts.viewport.style.clipPath = hide > 0.5 ? `inset(0 0 ${hide}px 0)` : "";
  }

  function show(wipe: boolean): void {
    const page = pages[index] ?? { start: 0, end: height };
    const ratio = window.devicePixelRatio || 1;
    const shift = Math.round(page.start * ratio) / ratio;
    parts.content.style.transform = shift > 0 ? `translateY(${-shift}px)` : "";
    // With more below, the page also hides its last row's blank bottom dot
    // row, where the CRT glow of the next row's tops would show.
    const glow = index < pages.length - 1 ? row / 8 : 0;
    const visible = Math.max(0, page.end - page.start - glow);
    wiping?.finish();
    wiping = null;
    if (wipe) {
      // Row by row from the top, as if the page came over the modem.
      const steps = Math.max(1, Math.ceil(visible / row));
      wiping = motion().play(WIPE_MS, (progress) => clipTo(progress >= 1 ? visible : Math.min(visible, Math.ceil(progress * steps) * row)));
    } else {
      clipTo(visible);
    }
    onView(index, pages.length);
  }

  function goTo(next: number, wipe: boolean): void {
    index = next;
    const start = pages[next]?.start ?? 0;
    anchor = next === 0 ? null : (rows.find((entry) => entry.top >= start - 0.5)?.element ?? null);
    show(wipe);
  }

  function measure(): void {
    if (!live) return;
    height = parts.viewport.clientHeight;
    pages = pageBreaks(collect(), height, row);
    if (anchor && anchor.isConnected && index > 0) {
      index = pageAt(pages, anchor.getBoundingClientRect().top - contentTop());
    } else {
      index = 0;
      anchor = null;
    }
    show(false);
  }

  /** True when `element` is part of the screen and not whole on the page
   *  showing: clipped off it, or cut at its edge. */
  function hides(element: Element | null): boolean {
    if (!element || element === parts.content || !parts.content.contains(element)) return false;
    const box = element.getBoundingClientRect();
    if (box.width === 0 && box.height === 0) return false;
    const page = pages[index];
    if (!page) return false;
    const top = contentTop();
    return box.top - top < page.start - 0.5 || box.bottom - top > page.end + 0.5;
  }

  /** The screen's focusable parts that are whole on the page showing, in
   *  order: where Tab and the arrows start from the page's landmark. */
  function inView(): HTMLElement[] {
    return [...parts.content.querySelectorAll<HTMLElement>(FOCUSABLE)].filter(
      (element) => element.getClientRects().length > 0 && !hides(element),
    );
  }

  /** A turn the visitor asked for (a key, the wheel, a swipe, PREV or MORE).
   *  When it hides the focused part of the screen, the focus moves to the
   *  body itself, a landmark that names the page and does nothing on Space
   *  or Enter, so a key never acts on a control no one can see. Focus in
   *  the frame, the pager's buttons included, stays where it is. */
  function turn(to: Turn): void {
    const next = turnTo(to, index, pages.length);
    if (next === index) return;
    goTo(next, true);
    if (hides(document.activeElement)) parts.viewport.focus({ preventScroll: true });
  }

  // From the landmark, Tab goes to the first part of the screen on the page
  // showing (Shift+Tab to the last), not back to one off it; with none on
  // the page, on to the frame's bottom.
  const onLandmarkKey = (event: KeyboardEvent) => {
    if (event.key !== "Tab" || event.target !== parts.viewport || event.ctrlKey || event.metaKey || event.altKey) return;
    const visible = inView();
    const target =
      (event.shiftKey ? visible[visible.length - 1] : visible[0]) ??
      (event.shiftKey ? null : parts.monitor.querySelector<HTMLElement>(`.bbs-bottom :is(${FOCUSABLE})`));
    if (!target) return;
    event.preventDefault();
    target.focus({ preventScroll: true });
  };

  // Focus moving off the page, as Tab, the arrows or a panel opening move
  // it, turns to the page that shows it whole. The pointer's own focus is
  // on what it is over, so it never turns the page under it.
  const onFocus = (event: FocusEvent) => {
    const target = event.target;
    if (!(target instanceof Element) || target === parts.content || target.matches(":hover")) return;
    const box = target.getBoundingClientRect();
    if (box.width === 0 && box.height === 0) return;
    const top = contentTop();
    const next = pageShowing(pages, box.top - top, box.bottom - top, index);
    if (next !== index) goTo(next, true);
  };

  // The wheel over the monitor never scrolls the page; it turns a page a
  // gesture. Pinch zoom (the wheel with Ctrl) is the browser's.
  const onWheel = (event: WheelEvent) => {
    if (event.ctrlKey) return;
    event.preventDefault();
    const scale = event.deltaMode === 1 ? row : event.deltaMode === 2 ? Math.max(row, height) : 1;
    const step = wheel(wheelState, event.deltaY * scale, now());
    wheelState = step.state;
    if (step.turn !== 0) turn(step.turn > 0 ? "next" : "prev");
  };

  const onTouchStart = (event: TouchEvent) => {
    const finger = event.touches.length === 1 ? event.touches[0] : undefined;
    touch = finger ? { x: finger.clientX, y: finger.clientY } : null;
  };
  const onTouchMove = (event: TouchEvent) => {
    const finger = event.touches.length === 1 ? event.touches[0] : undefined;
    if (!finger || !touch) {
      touch = null;
      return;
    }
    const moved = Math.max(Math.abs(finger.clientX - touch.x), Math.abs(finger.clientY - touch.y));
    if (moved > TOUCH_SLOP_PX && event.cancelable) event.preventDefault();
  };
  const onTouchCancel = () => {
    touch = null;
  };
  const onTouchEnd = (event: TouchEvent) => {
    const finger = event.changedTouches[0];
    const from = touch;
    touch = null;
    if (!finger || !from) return;
    const way = swipe(finger.clientX - from.x, finger.clientY - from.y);
    if (way !== 0) turn(way > 0 ? "next" : "prev");
  };

  parts.content.addEventListener("focusin", onFocus);
  parts.viewport.addEventListener("keydown", onLandmarkKey);
  parts.monitor.addEventListener("wheel", onWheel, { passive: false });
  parts.monitor.addEventListener("touchstart", onTouchStart, { passive: true });
  parts.monitor.addEventListener("touchmove", onTouchMove, { passive: false });
  parts.monitor.addEventListener("touchend", onTouchEnd, { passive: true });
  parts.monitor.addEventListener("touchcancel", onTouchCancel, { passive: true });

  // New data, a panel opening, a font arriving or a resize: the pages are
  // broken afresh, before the browser paints.
  const resized = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(() => measure());
  resized?.observe(parts.viewport);
  resized?.observe(parts.content);
  const changed = typeof MutationObserver === "undefined" ? null : new MutationObserver(() => measure());
  changed?.observe(parts.content, { childList: true, subtree: true, characterData: true });
  void document.fonts?.ready.then(() => measure());
  measure();

  return {
    turn,
    hides,
    measure,
    setRow(next: number) {
      if (next > 0 && next !== row) {
        row = next;
        measure();
      }
    },
    /** A screen opened: page 1. */
    reset() {
      index = 0;
      anchor = null;
      wheelState = WHEEL_AT_REST;
      show(false);
    },
    dispose() {
      live = false;
      wiping?.finish();
      resized?.disconnect();
      changed?.disconnect();
      parts.content.removeEventListener("focusin", onFocus);
      parts.viewport.removeEventListener("keydown", onLandmarkKey);
      parts.monitor.removeEventListener("wheel", onWheel);
      parts.monitor.removeEventListener("touchstart", onTouchStart);
      parts.monitor.removeEventListener("touchmove", onTouchMove);
      parts.monitor.removeEventListener("touchend", onTouchEnd);
      parts.monitor.removeEventListener("touchcancel", onTouchCancel);
      parts.content.style.transform = "";
      parts.viewport.style.clipPath = "";
    },
  };
}

/** The pager over the body's `viewport`, with rows `row` px tall; a new
 *  `resetKey` (a screen opened) turns back to page 1. */
export function usePager(
  refs: { viewport: RefObject<HTMLElement | null>; content: RefObject<HTMLElement | null>; monitor: RefObject<HTMLElement | null> },
  row: number,
  resetKey: string,
): Pager {
  const [view, setView] = useState({ index: 0, count: 1 });
  const controller = useRef<ReturnType<typeof createPagerController> | null>(null);
  const { viewport, content, monitor } = refs;

  useLayoutEffect(() => {
    if (!viewport.current || !content.current || !monitor.current) return;
    const made = createPagerController({ viewport: viewport.current, content: content.current, monitor: monitor.current }, (index, count) =>
      setView((before) => (before.index === index && before.count === count ? before : { index, count })),
    );
    controller.current = made;
    return () => {
      made.dispose();
      controller.current = null;
    };
  }, [viewport, content, monitor]);
  useLayoutEffect(() => controller.current?.setRow(row), [row]);
  useLayoutEffect(() => controller.current?.reset(), [resetKey]);

  const turn = useCallback((to: Turn) => controller.current?.turn(to), []);
  const hides = useCallback((element: Element | null) => controller.current?.hides(element) ?? false, []);
  return useMemo(() => ({ ...view, turn, hides }), [view, turn, hides]);
}

/** The pager's row in the frame, under the body: `-- MORE --  PAGE 2 OF 5`
 *  with `◂ PREV` and `MORE ▸`, real buttons with their keys; blank on a
 *  screen that fits. Its live line tells a screen reader the page. */
export function PagerBar({ pager, columns }: { pager: Pager; columns: 40 | 80 }) {
  const words = pagerWords(pager.index, pager.count, columns);
  return (
    <div className="bbs-pager">
      {words === null ? null : (
        <>
          <p className="bbs-pager-where" aria-hidden="true">
            {words}
          </p>
          <p className="bbs-pager-turns">
            <button
              type="button"
              className="bbs-pager-turn"
              aria-keyshortcuts="Shift+Space PageUp"
              disabled={pager.index <= 0}
              onClick={() => pager.turn("prev")}
            >
              <span className="bbs-key" aria-hidden="true">
                {"\u25c2 "}
              </span>
              PREV
            </button>
            <button
              type="button"
              className="bbs-pager-turn"
              aria-keyshortcuts="Space PageDown"
              disabled={pager.index >= pager.count - 1}
              onClick={() => pager.turn("next")}
            >
              MORE
              <span className="bbs-key" aria-hidden="true">
                {" \u25b8"}
              </span>
            </button>
          </p>
        </>
      )}
      <p className="bbs-sr" aria-live="polite">
        {words === null ? "" : `Page ${pager.index + 1} of ${pager.count}`}
      </p>
    </div>
  );
}
