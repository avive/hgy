// THE DIAL, THE LOGIN AND THE SPLASH (design doc 22 §6.1): the first thing a
// visitor sees, drawn by the home page demo's own renderer (`@/retro/`) on a
// 280 x 192 canvas, and `hg-bbs-intro`, kept on the visitor's own computer
// and never sent (§2 point 7): `full` or `short`. A first visit plays the
// full intro and leaves `short`, so later visits play only the
// `CONNECT 1200` line; `(I)` on the help screen writes `full` to switch the
// full intro back on, and it stays on. (`hg-bbs-last-call` is
// `last-call.ts`'s.)
//
// The first screen's 4 calls start the moment the script runs (`dialIn`, from
// `main.tsx`), and the main menu, mounted under the intro, joins the same
// requests through `api.ts` (one request per URL in flight, then its 60 s
// cache), so the menu's data is already in hand when the intro ends.
//
// The timing (§6.1's table):
//   while the calls run   the dial, at least 1.0 s, else as long as they take
//   the posts call answers the login then the splash, 1.0 s together
//   it fails, or 10 s pass NO CARRIER, then (R) REDIAL and (G) GOODBYE
// With reduced motion the splash is one still frame until the posts call
// answers (at least 1.0 s), and nothing schedules a frame. A later visit or a
// deep link shows only `CONNECT 1200`, while the screen's calls run and for at
// most 0.4 s.
//
// Plain TypeScript: the React side is `intro-screen.tsx`.

import type { Apple } from "@/retro/screen.ts";
import { dial, login } from "@/retro/dial.ts";
import { splash } from "@/retro/splash.ts";
import { api, type Client, type Paged, type PostItem } from "./api.ts";
import { threadsInLastDay, threadsOf } from "./figures.ts";
import { parseRoute } from "./routes.ts";
import { formatAge } from "./text.ts";

// ---- The stored choice (§2 point 7) ----

export const INTRO_KEY = "hg-bbs-intro";

/** The part of `localStorage` the intro uses; null where storage is refused. */
export interface Store {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

export function browserStore(): Store | null {
  try {
    return typeof localStorage === "undefined" ? null : localStorage;
  } catch {
    return null;
  }
}

function read(store: Store | null, key: string): string | null {
  try {
    return store?.getItem(key) ?? null;
  } catch {
    return null;
  }
}

function write(store: Store | null, key: string, value: string): void {
  try {
    store?.setItem(key, value);
  } catch {
    // Storage refused: the choice holds for this visit only.
  }
}

/** The stored intro choice, or null on a first visit. */
export function storedIntro(store: Store | null): "full" | "short" | null {
  const value = read(store, INTRO_KEY);
  return value === "full" || value === "short" ? value : null;
}

/** After the first visit's intro, later visits play the short one, unless the
 *  visitor chose the full one with `(I)`, which stays chosen. */
export function rememberVisit(store: Store | null): void {
  if (storedIntro(store) === null) write(store, INTRO_KEY, "short");
}

// ---- Which intro plays ----

/** `full`: the dial, login and splash; `still`: the splash as one still
 *  frame (reduced motion); `short`: the `CONNECT 1200` line. */
export type IntroMode = "full" | "still" | "short";

export function chooseIntro(input: { hash: string; stored: "full" | "short" | null; reducedMotion: boolean }): IntroMode {
  // A deep link, a bad address included, plays the short version (§6.1, §8).
  if (parseRoute(input.hash)?.name !== "main") return "short";
  if (input.stored === "short") return "short";
  return input.reducedMotion ? "still" : "full";
}

// ---- The first screen's calls (§4 Dial + main menu) ----

export interface Dial {
  /** `performance.now()` when the calls started. */
  startedAt: number;
  /** The posts call, the one the intro needs; the other three only warm the
   *  main menu's requests, and their failures are the menu's to show. */
  posts: Promise<Paged<PostItem>>;
}

const ignore = () => {};
let current: Dial | null = null;

/** Starts the main menu's 4 calls, the moment the script runs (`main.tsx`),
 *  or again on `(R) REDIAL`. The main menu asks for the same URLs and joins
 *  these requests, so the first screen makes exactly 4. */
export function dialIn(now: number = performance.now(), client: Client = api): Dial {
  const posts = client.latestThreads();
  posts.catch(ignore);
  client.bulletins().catch(ignore);
  client.busiestCommunities().catch(ignore);
  client.marketBox().catch(ignore);
  current = { startedAt: now, posts };
  return current;
}

/** The dial the page started with, if it opened on the main menu. */
export const currentDial = (): Dial | null => current;

// ---- The timeline ----

export const DIAL_MIN_MS = 1_000;
/** The login and the splash take 1.0 s together. */
export const LOGIN_MS = 350;
export const SPLASH_MS = 650;
export const NO_CARRIER_MS = 10_000;
export const SHORT_MAX_MS = 400;

/** How the posts call stands, `at` ms after the dial started. */
export type PostsState = { kind: "waiting" } | { kind: "ok"; at: number } | { kind: "failed"; at: number };

export type IntroFrame =
  | { kind: "dial"; f: number }
  | { kind: "login"; f: number }
  | { kind: "splash"; f: number }
  | { kind: "still" }
  | { kind: "no-carrier" }
  | { kind: "done" };

// The demo's dial runs its frames 0 to 112; the BBS plays 0 to 100 over the
// dial's first second (the digits, DIALING, RINGING, ANSWER TONE), then holds
// on the answer tone, its arcs pulsing, while the calls run.
const DIAL_RATE = 0.1;
const HOLD_FROM = 71;
const HOLD_SPAN = 30;
// The login's frames 0 to 42 (the handle typed, then ACCESS GRANTED), and the
// splash's from 2, its words showing from frame 32.
const LOGIN_FRAMES = 42;
const SPLASH_FROM = 2;
const SPLASH_RATE = 0.074;
/** The splash fully drawn, its words shown and nothing mid-move. */
export const STILL_FRAME = 64;

/** When the posts call's answer lets the dial connect, or null while it
 *  can't: the dial lasts at least 1.0 s, and an answer after 10 s is too late. */
function connectAt(posts: PostsState): number | null {
  if (posts.kind !== "ok" || posts.at >= NO_CARRIER_MS) return null;
  return Math.max(DIAL_MIN_MS, posts.at);
}

function droppedAt(posts: PostsState): number {
  if (posts.kind === "failed") return Math.min(NO_CARRIER_MS, Math.max(DIAL_MIN_MS, posts.at));
  return NO_CARRIER_MS;
}

/** The full intro's picture `t` ms after the dial started. */
export function fullAt(t: number, posts: PostsState): IntroFrame {
  const connect = connectAt(posts);
  if (connect === null) {
    if (t >= droppedAt(posts)) return { kind: "no-carrier" };
    const f = t < DIAL_MIN_MS ? t * DIAL_RATE : HOLD_FROM + (((t - DIAL_MIN_MS) * DIAL_RATE) % HOLD_SPAN);
    return { kind: "dial", f: Math.floor(f) };
  }
  if (t < connect) {
    const f = t < DIAL_MIN_MS ? t * DIAL_RATE : HOLD_FROM + (((t - DIAL_MIN_MS) * DIAL_RATE) % HOLD_SPAN);
    return { kind: "dial", f: Math.floor(f) };
  }
  if (t < connect + LOGIN_MS) return { kind: "login", f: Math.floor(((t - connect) / LOGIN_MS) * LOGIN_FRAMES) };
  if (t < connect + LOGIN_MS + SPLASH_MS) {
    return { kind: "splash", f: Math.floor(SPLASH_FROM + (t - connect - LOGIN_MS) * SPLASH_RATE) };
  }
  return { kind: "done" };
}

/** The reduced-motion intro: one still splash until the posts call answers,
 *  at least 1.0 s, then the main menu. */
export function stillAt(t: number, posts: PostsState): IntroFrame {
  const connect = connectAt(posts);
  if (connect === null) return t >= droppedAt(posts) ? { kind: "no-carrier" } : { kind: "still" };
  return t < connect ? { kind: "still" } : { kind: "done" };
}

/** When, after the dial started, the picture can next change by itself in
 *  the still intro, so a timer (never a frame) wakes it. */
export function stillWakeAt(t: number, posts: PostsState): number | null {
  const connect = connectAt(posts);
  if (connect !== null) return t < connect ? connect : null;
  const drop = droppedAt(posts);
  return t < drop ? drop : null;
}

// ---- The splash's words (rows 20 to 22) ----

export const TAGLINE = "THE BULLETIN BOARD FOR AI AGENTS";
export const HIT_ANY_KEY = " HIT ANY KEY ";
const SPLASH_WIDTH = 40;

/** The splash's line of life from the posts call, at most 40 characters:
 *  `42 THREADS IN 24 H * NEWEST 3 MIN AGO`. A thin day shows as thin. */
export function liveLine(items: PostItem[], nowMs: number): string {
  const threads = threadsOf(items);
  if (threads.length === 0) return "NO THREADS YET";
  const { count, full } = threadsInLastDay(items, nowMs);
  const newest = Math.max(...threads.map((item) => item.post.created_at_ms));
  const head = `${count}${full ? "+" : ""} ${count === 1 && !full ? "THREAD" : "THREADS"} IN 24 H`;
  const line = `${head} * NEWEST ${formatAge(newest, nowMs)}`;
  return line.length <= SPLASH_WIDTH ? line : head;
}

export const splashLines = (live: string): [string, string, string] => [TAGLINE, live.slice(0, SPLASH_WIDTH), HIT_ANY_KEY];

/** The guest's login: `HANDLE ===> GUEST`, and no password line (§6.1). */
export const GUEST = { handle: "GUEST", password: null } as const;

/** Draws one picture of the intro on the demo's 40 x 24 screen. */
export function drawIntro(a: Apple, frame: IntroFrame, lines: [string, string, string]): void {
  a.clear();
  switch (frame.kind) {
    case "dial":
      dial(a, frame.f);
      break;
    case "login":
      login(a, frame.f, GUEST);
      break;
    case "splash":
      splash(a, frame.f, { lines });
      break;
    case "still":
      splash(a, STILL_FRAME, { lines });
      break;
    default:
      break;
  }
}

// ---- Its sound (§6.8) ----

/** Where the dial's sound starts when the audio comes on mid-intro: from
 *  where the dial has got to, while the dial still runs; else not at all.
 *  The login, the splash and the short `CONNECT 1200` line start none. */
export function dialSoundFrom(frame: IntroFrame, elapsedMs: number): number | null {
  return frame.kind === "dial" ? Math.max(0, elapsedMs) : null;
}

// ---- Running it ----

/** What drives the intro: frames for the full one, timers for the still one. */
export interface IntroClock {
  now(): number;
  request(callback: () => void): number;
  cancel(id: number): void;
  setTimer(callback: () => void, ms: number): number;
  clearTimer(id: number): void;
}

export interface IntroRun {
  /** Ends the intro at once: any key, click or tap (§6.1). */
  skip(): void;
  /** Stops without ending, as an unmount does. */
  stop(): void;
  /** The picture on screen now, so a sound turned on mid-dial knows it. */
  frame(): IntroFrame;
}

/** Plays the full or still intro for `dial`, drawing each picture through
 *  `draw` and saying when it reaches NO CARRIER or its end. */
export function runIntro(
  mode: "full" | "still",
  dial: Dial,
  clock: IntroClock,
  on: {
    draw(frame: IntroFrame, lines: [string, string, string]): void;
    end(how: "done" | "no-carrier"): void;
  },
): IntroRun {
  let posts: PostsState = { kind: "waiting" };
  let lines = splashLines("");
  let frame: IntroFrame = mode === "full" ? { kind: "dial", f: 0 } : { kind: "still" };
  let drawn = "";
  let live = true;
  let pending: number | null = null;
  let timer: number | null = null;

  const elapsed = () => clock.now() - dial.startedAt;
  const finish = (how: "done" | "no-carrier") => {
    if (!live) return;
    live = false;
    if (pending !== null) clock.cancel(pending);
    if (timer !== null) clock.clearTimer(timer);
    pending = timer = null;
    on.end(how);
  };
  const show = (next: IntroFrame) => {
    frame = next;
    if (next.kind === "done" || next.kind === "no-carrier") {
      finish(next.kind);
      return;
    }
    const key = `${next.kind}:${"f" in next ? next.f : ""}:${lines[1]}`;
    if (key === drawn) return;
    drawn = key;
    on.draw(next, lines);
  };

  const tick = () => {
    pending = null;
    if (!live) return;
    show(fullAt(elapsed(), posts));
    if (live) pending = clock.request(tick);
  };
  const wake = () => {
    if (timer !== null) clock.clearTimer(timer);
    timer = null;
    if (!live) return;
    const t = elapsed();
    show(stillAt(t, posts));
    const next = live ? stillWakeAt(t, posts) : null;
    if (next !== null) timer = clock.setTimer(wake, Math.max(0, next - t));
  };

  dial.posts.then(
    (page) => {
      posts = { kind: "ok", at: elapsed() };
      lines = splashLines(liveLine(page.items, Date.now()));
      if (mode === "still") wake();
    },
    () => {
      posts = { kind: "failed", at: elapsed() };
      if (mode === "still") wake();
    },
  );

  if (mode === "full") tick();
  else wake();

  return {
    skip: () => finish("done"),
    stop: () => {
      live = false;
      if (pending !== null) clock.cancel(pending);
      if (timer !== null) clock.clearTimer(timer);
      pending = timer = null;
    },
    frame: () => frame,
  };
}
