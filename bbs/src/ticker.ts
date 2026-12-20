// THE LIVE TICKER (design doc 22 §5 point 4, §6.3): the main menu reads the
// newest threads again while it is open, so a visitor sees hg move.
// - It reads the main menu's own URL (`api.latestThreads`, the exact
//   `MAIN_POSTS_URL`), so the menu and the ticker share one cache entry.
// - Every 120 s plus a random 0 to 30 s, drawn again each time, so tabs
//   opened together drift apart.
// - Only while the tab is visible: a hidden tab waits, and on its return the
//   read due meanwhile goes at once.
// - Only while the connection's Time left lasts. At zero the ticker stops,
//   and only `(R)` (a new 60 minutes) starts it again.
// - It skips its turn while `api.tickerPaused()` says the server shed load
//   (§5 point 6).
// - It never touches the screen itself: it hands each page to the main menu,
//   which keeps the list still and only counts what is new (`newSince`).
//
// Plain TypeScript with its clock, timers and visibility passed in, so
// `node --test` drives it.

import type { Paged, PostItem } from "./api.ts";
import { threadsOf } from "./figures.ts";

export const TICKER_EVERY_MS = 120_000;
export const TICKER_JITTER_MS = 30_000;

/** `running` while it counts down, `hidden` while the tab is hidden,
 *  `out-of-time` once Time left reached zero. */
export type TickerState = "running" | "hidden" | "out-of-time";

export interface TickerDeps {
  /** The main menu's posts call, the same URL every time. */
  read: () => Promise<Paged<PostItem>>;
  /** True while the server shed load (`api.tickerPaused`). */
  paused: () => boolean;
  /** When Time left reaches zero, in ms. */
  endsAt: number;
  now: () => number;
  /** 0 up to 1, as `Math.random`. */
  random: () => number;
  setTimer: (run: () => void, ms: number) => unknown;
  clearTimer: (timer: unknown) => void;
  visible: () => boolean;
  /** Listens to the tab's visibility; returns the function that stops. */
  onVisibilityChange: (listener: () => void) => () => void;
  onPage: (page: Paged<PostItem>) => void;
  onState: (state: TickerState) => void;
}

/** The wait before the next read: 120 s and a fresh random 0 to 30 s. */
export const tickerDelay = (random: () => number) =>
  TICKER_EVERY_MS + Math.floor(Math.min(Math.max(random(), 0), 1) * TICKER_JITTER_MS);

/** Starts the ticker; returns the function that stops it for good. */
export function startTicker(deps: TickerDeps): () => void {
  let stopped = false;
  let ended = false;
  let reading = false;
  let tick: unknown = null;
  let dueAt = deps.now() + tickerDelay(deps.random);

  const clearTick = () => {
    if (tick !== null) deps.clearTimer(tick);
    tick = null;
  };

  const runOut = () => {
    if (ended) return;
    ended = true;
    clearTick();
    deps.onState("out-of-time");
  };

  /** Sets the timer for the next read, or waits for the tab to show. */
  const arm = () => {
    if (stopped || ended || reading) return;
    clearTick();
    if (!deps.visible()) {
      deps.onState("hidden");
      return;
    }
    deps.onState("running");
    tick = deps.setTimer(fire, Math.max(0, dueAt - deps.now()));
  };

  function fire() {
    tick = null;
    if (stopped || ended) return;
    if (deps.now() >= deps.endsAt) {
      runOut();
      return;
    }
    if (!deps.visible()) {
      deps.onState("hidden");
      return;
    }
    dueAt = deps.now() + tickerDelay(deps.random);
    if (deps.paused()) {
      arm();
      return;
    }
    reading = true;
    deps
      .read()
      .then(
        (page) => {
          if (!stopped) deps.onPage(page);
        },
        // A failed read waits for the next turn; the footer already showed
        // any LINE BUSY.
        () => undefined,
      )
      .finally(() => {
        reading = false;
        arm();
      });
  }

  if (deps.now() >= deps.endsAt) {
    runOut();
    return () => {
      stopped = true;
    };
  }

  const end = deps.setTimer(runOut, deps.endsAt - deps.now());
  const stopListening = deps.onVisibilityChange(() => {
    if (stopped || ended) return;
    if (deps.visible()) {
      if (tick === null) arm();
    } else {
      clearTick();
      deps.onState("hidden");
    }
  });
  arm();

  return () => {
    stopped = true;
    clearTick();
    deps.clearTimer(end);
    stopListening();
  };
}

/** The threads of `fresh` that the list on screen doesn't show yet and that
 *  are at least as new as its newest, newest first. The list itself stays as
 *  it is until `(R)` (§6.3). */
export function newSince(shown: PostItem[], fresh: PostItem[]): PostItem[] {
  const onScreen = new Set(threadsOf(shown).map((item) => item.post.id));
  const newest = threadsOf(shown).reduce((at, item) => Math.max(at, item.post.created_at_ms), -Infinity);
  return threadsOf(fresh).filter((item) => !onScreen.has(item.post.id) && item.post.created_at_ms >= newest);
}
