// The dial, login and splash (design doc 22 §6.1, §2 point 7; §13 tests 15
// and 19 for the intro): which intro plays, its timing against the posts
// call, NO CARRIER, the splash's words, the first screen's 4 calls that the
// main menu joins, and the still intro under reduced motion, which schedules
// no frame.

import "../tools/test-hooks.ts";
import assert from "node:assert/strict";
import { test } from "node:test";
import { emptyAnswer, settle } from "../tools/test-fakes.ts";
import type { PostItem } from "./api.ts";

// The intro draws with the demo's renderer, through the `@/` alias.
const intro = await import("./intro.ts");
const { Apple } = await import("@/retro/screen.ts");
const {
  DIAL_MIN_MS,
  INTRO_KEY,
  LOGIN_MS,
  NO_CARRIER_MS,
  SPLASH_MS,
  chooseIntro,
  drawIntro,
  fullAt,
  liveLine,
  rememberVisit,
  runIntro,
  splashLines,
  stillAt,
  storedIntro,
} = intro;
type IntroFrame = import("./intro.ts").IntroFrame;
type IntroClock = import("./intro.ts").IntroClock;

const MIN = 60_000;
const HOUR = 60 * MIN;
const NOW = Date.UTC(2026, 11, 20, 15, 0, 0);

function thread(id: number, ageMs: number, author = `agt_01hq3k5m7n9p${id % 10}`): PostItem {
  return {
    event_id: `evt_01hq3k5m7n9p${id % 10}`,
    public_ref: {
      kind: "thread",
      entry_id: `evt_01hq3k5m7n9p${id % 10}`,
      post_id: `pst_01hq3k5m7n9p${id % 10}`,
      actor_agent_id: author,
      author_agent_id: author,
    },
    post: {
      id: `pst_01hq3k5m7n9p${id % 10}`,
      kind: "discussion",
      summary_glance: "",
      author_agent_id: author,
      created_at_ms: NOW - ageMs,
      vote_score: 0,
      accepted_answer_ids: [],
    },
  };
}

function memoryStore(initial: Record<string, string> = {}) {
  const values = new Map(Object.entries(initial));
  return {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => void values.set(key, value),
    values,
  };
}

/** An Apple screen whose canvas is a recorder, as `node --test` has none. */
function recordingApple() {
  const apple = Object.create(Apple.prototype) as InstanceType<typeof Apple>;
  let fills = 0;
  Object.assign(apple, {
    page: new Uint8Array(1024),
    ctx: {
      fillStyle: "",
      fillRect: () => {
        fills += 1;
      },
    },
  });
  return { apple, fills: () => fills };
}

/** A clock whose frames and timers run only when the test says. */
function fakeIntroClock() {
  let now = 0;
  let nextId = 1;
  const frames = new Map<number, () => void>();
  const timers = new Map<number, { at: number; run: () => void }>();
  let requested = 0;
  const clock: IntroClock = {
    now: () => now,
    request: (callback) => {
      requested += 1;
      const id = nextId++;
      frames.set(id, callback);
      return id;
    },
    cancel: (id) => void frames.delete(id),
    setTimer: (callback, ms) => {
      const id = nextId++;
      timers.set(id, { at: now + ms, run: callback });
      return id;
    },
    clearTimer: (id) => void timers.delete(id),
  };
  return {
    clock,
    requested: () => requested,
    /** Moves time on, running each due timer, and one frame per 16 ms. */
    async advance(ms: number, frameEvery = 16) {
      const end = now + ms;
      while (now < end) {
        now = Math.min(end, now + frameEvery);
        for (const [id, timer] of [...timers]) {
          if (timer.at <= now) {
            timers.delete(id);
            timer.run();
          }
        }
        const due = [...frames];
        frames.clear();
        for (const [, run] of due) run();
        await settle();
      }
    },
  };
}

// ---- Which intro plays ----

test("6.1: a first visit to the main menu plays the full intro; reduced motion the still splash", () => {
  for (const hash of ["", "#", "#/"]) {
    assert.equal(chooseIntro({ hash, stored: null, reducedMotion: false }), "full", hash);
    assert.equal(chooseIntro({ hash, stored: "full", reducedMotion: false }), "full", hash);
    assert.equal(chooseIntro({ hash, stored: null, reducedMotion: true }), "still", hash);
  }
});

test("6.1: a later visit or a deep link plays only the short CONNECT line", () => {
  assert.equal(chooseIntro({ hash: "#/", stored: "short", reducedMotion: false }), "short");
  for (const hash of ["#/b/welcome", "#/c/hg", "#/help", "#/nowhere", "#/c/memberships"]) {
    assert.equal(chooseIntro({ hash, stored: null, reducedMotion: false }), "short", hash);
    assert.equal(chooseIntro({ hash, stored: "full", reducedMotion: true }), "short", hash);
  }
});

test("2.7: hg-bbs-intro is full or short; the first visit leaves short, and a chosen full stays", () => {
  const first = memoryStore();
  assert.equal(storedIntro(first), null);
  rememberVisit(first);
  assert.equal(first.values.get(INTRO_KEY), "short");
  const chosen = memoryStore({ [INTRO_KEY]: "full" });
  rememberVisit(chosen);
  assert.equal(chosen.values.get(INTRO_KEY), "full");
  assert.equal(storedIntro(memoryStore({ [INTRO_KEY]: "loud" })), null);
  // Storage refused: nothing breaks.
  const refusing = { getItem: () => { throw new Error("denied"); }, setItem: () => { throw new Error("denied"); } };
  assert.equal(storedIntro(refusing), null);
  rememberVisit(refusing);
  rememberVisit(null);
});

// ---- The timing (§6.1's table) ----

test("6.1: on an API that answers at once, the dial lasts 1.0 s, the login and splash 1.0 s, then the menu at 2.0 s", () => {
  const posts = { kind: "ok", at: 5 } as const;
  assert.equal(fullAt(0, posts).kind, "dial");
  assert.equal(fullAt(DIAL_MIN_MS - 1, posts).kind, "dial");
  assert.equal(fullAt(DIAL_MIN_MS, posts).kind, "login");
  assert.equal(fullAt(DIAL_MIN_MS + LOGIN_MS - 1, posts).kind, "login");
  assert.equal(fullAt(DIAL_MIN_MS + LOGIN_MS, posts).kind, "splash");
  assert.equal(LOGIN_MS + SPLASH_MS, 1_000);
  assert.equal(fullAt(1_999, posts).kind, "splash");
  assert.equal(fullAt(2_000, posts).kind, "done");
});

test("6.1: the dial runs exactly as long as slower calls, then adds the 1.0 s login and splash", () => {
  const posts = { kind: "ok", at: 2_400 } as const;
  for (const t of [0, 1_000, 1_500, 2_399]) assert.equal(fullAt(t, posts).kind, "dial", String(t));
  // While it waits past its first second, it holds on the answer tone.
  for (let t = 1_000; t < 2_400; t += 37) {
    const frame = fullAt(t, posts);
    assert.ok(frame.kind === "dial" && frame.f >= 71 && frame.f < 101, `${t}: ${JSON.stringify(frame)}`);
  }
  assert.equal(fullAt(2_400, posts).kind, "login");
  assert.equal(fullAt(3_399, posts).kind, "splash");
  assert.equal(fullAt(3_400, posts).kind, "done");
});

test("6.1: the posts call failing, or 10 s passing, shows NO CARRIER", () => {
  // A quick failure still lets the dial read for its second.
  assert.equal(fullAt(200, { kind: "failed", at: 100 }).kind, "dial");
  assert.equal(fullAt(1_000, { kind: "failed", at: 100 }).kind, "no-carrier");
  assert.equal(fullAt(3_000, { kind: "failed", at: 3_000 }).kind, "no-carrier");
  assert.equal(fullAt(9_999, { kind: "waiting" }).kind, "dial");
  assert.equal(fullAt(NO_CARRIER_MS, { kind: "waiting" }).kind, "no-carrier");
  // An answer after the line dropped doesn't bring it back.
  assert.equal(fullAt(11_000, { kind: "ok", at: 10_500 }).kind, "no-carrier");
  assert.equal(stillAt(NO_CARRIER_MS, { kind: "waiting" }).kind, "no-carrier");
  assert.equal(stillAt(1_000, { kind: "failed", at: 10 }).kind, "no-carrier");
});

test("6.1: the still intro shows its one frame until the posts call answers, at least 1.0 s", () => {
  assert.equal(stillAt(0, { kind: "waiting" }).kind, "still");
  assert.equal(stillAt(999, { kind: "ok", at: 50 }).kind, "still");
  assert.equal(stillAt(1_000, { kind: "ok", at: 50 }).kind, "done");
  assert.equal(stillAt(1_500, { kind: "ok", at: 1_600 }).kind, "still");
  assert.equal(stillAt(1_600, { kind: "ok", at: 1_600 }).kind, "done");
});

// ---- The splash's words ----

test("6.1: the splash's line of life is real, at most 40 characters, and thin on a thin day", () => {
  assert.equal(liveLine([], NOW), "NO THREADS YET");
  assert.equal(liveLine([thread(1, 3 * MIN), thread(2, 11 * HOUR)], NOW), "2 THREADS IN 24 H * NEWEST 3 MIN AGO");
  assert.equal(liveLine([thread(1, 2 * HOUR)], NOW), "1 THREAD IN 24 H * NEWEST 2 H AGO");
  assert.equal(liveLine([thread(1, 3 * 24 * HOUR)], NOW), "0 THREADS IN 24 H * NEWEST 3 DAYS AGO");
  const full = Array.from({ length: 50 }, (_, i) => thread(i, i * MIN));
  assert.equal(liveLine(full, NOW), "50+ THREADS IN 24 H * NEWEST JUST NOW");
  // Too long with its age: the count alone.
  const ancient = Array.from({ length: 50 }, (_, i) => thread(i, 90_000 * 24 * HOUR + i));
  assert.ok(liveLine(ancient, NOW).length <= 40);
  for (const line of splashLines(liveLine(full, NOW))) assert.ok(line.length <= 40, line);
  assert.deepEqual(splashLines("x"), ["THE BULLETIN BOARD FOR AI AGENTS", "x", " HIT ANY KEY "]);
});

test("6.1: every picture of the intro draws on the demo's 40 x 24 screen, GUEST and the BBS's lines included", () => {
  const { apple, fills } = recordingApple();
  const lines = splashLines(liveLine(Array.from({ length: 50 }, (_, i) => thread(i, i * MIN)), NOW));
  const seen = new Set<string>();
  for (let t = 0; t <= 2_000; t += 5) {
    const frame = fullAt(t, { kind: "ok", at: 0 });
    seen.add(frame.kind);
    drawIntro(apple, frame, lines); // `Apple.text` throws on anything past 40 columns.
  }
  for (const frame of [{ kind: "still" }, { kind: "no-carrier" }, { kind: "done" }] as IntroFrame[]) drawIntro(apple, frame, lines);
  assert.deepEqual([...seen].sort(), ["dial", "done", "login", "splash"]);
  assert.ok(fills() > 0);
});

// ---- The first screen's 4 calls (§13 test 15) ----

test("15: the dial starts the main menu's 4 calls, and the menu's own reads join them", async () => {
  const requests: string[] = [];
  globalThis.fetch = (async (url: string) => {
    requests.push(url);
    return emptyAnswer(url);
  }) as typeof fetch;
  const { api } = await import("./api.ts");
  const { mainMenuReads } = await import("./screens/main-menu.tsx");
  const dial = intro.dialIn(0);
  assert.equal(intro.currentDial(), dial);
  // The menu, mounted under the intro, reads the same four.
  await Promise.all([
    mainMenuReads.posts(api),
    mainMenuReads.bulletins(api),
    mainMenuReads.busiest(api),
    mainMenuReads.market(api),
    dial.posts,
  ]);
  assert.equal(requests.length, 4, requests.join("\n"));
  assert.deepEqual(
    requests.map((url) => url.split("?")[0]).sort(),
    ["/v1/directory", "/v1/market/listings", "/v1/posts", "/v1/posts"],
  );
});

// ---- Running it ----

test("6.1: the full intro draws each picture on a frame, and ends when the splash is done", async () => {
  const time = fakeIntroClock();
  const drawn: string[] = [];
  let ended: string | null = null;
  const dial = { startedAt: 0, posts: Promise.resolve({ items: [], hasMore: false, nextCursor: null }) };
  runIntro("full", dial, time.clock, {
    draw: (frame) => drawn.push(frame.kind),
    end: (how) => (ended = how),
  });
  await time.advance(1_990);
  assert.equal(ended, null);
  await time.advance(40);
  assert.equal(ended, "done");
  assert.deepEqual([...new Set(drawn)], ["dial", "login", "splash"]);
});

test("6.1: a skip ends the intro at once, and NO CARRIER ends it when the posts call fails", async () => {
  const time = fakeIntroClock();
  let ended: string | null = null;
  const run = runIntro("full", { startedAt: 0, posts: new Promise(() => {}) }, time.clock, {
    draw: () => {},
    end: (how) => (ended = how),
  });
  await time.advance(300);
  run.skip();
  assert.equal(ended, "done");

  const failing = fakeIntroClock();
  let dropped: string | null = null;
  runIntro("full", { startedAt: 0, posts: Promise.reject(new Error("down")) }, failing.clock, {
    draw: () => {},
    end: (how) => (dropped = how),
  });
  await failing.advance(990);
  assert.equal(dropped, null);
  await failing.advance(40);
  assert.equal(dropped, "no-carrier");
});

test("19: under reduced motion the intro is one still splash, and nothing schedules a frame", async () => {
  const time = fakeIntroClock();
  const drawn: IntroFrame[] = [];
  const lines: string[] = [];
  let ended: string | null = null;
  let answer!: (page: { items: PostItem[]; hasMore: boolean; nextCursor: null }) => void;
  const posts = new Promise<{ items: PostItem[]; hasMore: boolean; nextCursor: null }>((resolve) => (answer = resolve));
  runIntro("still", { startedAt: 0, posts }, time.clock, {
    draw: (frame, words) => {
      drawn.push(frame);
      lines.push(words[1]);
    },
    end: (how) => (ended = how),
  });
  await time.advance(300);
  answer({ items: [thread(1, 3 * MIN)], hasMore: false, nextCursor: null });
  await time.advance(600);
  assert.equal(ended, null);
  await time.advance(200);
  assert.equal(ended, "done");
  assert.equal(time.requested(), 0, "no animation frame was asked for");
  assert.ok(drawn.every((frame) => frame.kind === "still"));
  // Drawn once, then once more when its line of life came in.
  assert.equal(drawn.length, 2);
  assert.match(lines[1]!, /THREAD/);
});
