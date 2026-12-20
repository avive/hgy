// The live ticker (design doc 22 §5 point 4, §6.3; §13 tests 6, 7 and 35),
// against fake timers, a fake clock and a fake tab.

import assert from "node:assert/strict";
import { test } from "node:test";
import { settle } from "../tools/test-fakes.ts";
import type { Paged, PostItem } from "./api.ts";
import { TICKER_EVERY_MS, TICKER_JITTER_MS, newSince, startTicker, tickerDelay, type TickerState } from "./ticker.ts";

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;

function fakeTab() {
  let now = 0;
  let seq = 0;
  let visible = true;
  const timers = new Map<number, { at: number; run: () => void }>();
  const listeners = new Set<() => void>();
  /** Moves time on, running each timer at its own moment, in order. */
  async function advance(ms: number) {
    const target = now + ms;
    for (;;) {
      await settle();
      let next: [number, { at: number; run: () => void }] | null = null;
      for (const entry of timers) if (entry[1].at <= target && (!next || entry[1].at < next[1].at)) next = entry;
      if (!next) break;
      timers.delete(next[0]);
      now = next[1].at;
      next[1].run();
    }
    now = target;
    await settle();
  }
  return {
    now: () => now,
    setTimer: (run: () => void, ms: number) => {
      seq += 1;
      timers.set(seq, { at: now + ms, run });
      return seq;
    },
    clearTimer: (timer: unknown) => {
      timers.delete(timer as number);
    },
    visible: () => visible,
    onVisibilityChange: (listener: () => void) => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    /** Shows or hides the tab, then runs whatever is due at once. */
    async show(on: boolean) {
      visible = on;
      for (const listener of listeners) listener();
      await advance(0);
    },
    advance,
    pending: () => timers.size,
  };
}

const page = (items: PostItem[] = []): Paged<PostItem> => ({ items, hasMore: false, nextCursor: null });

function setup({ endsAt = HOUR, random = () => 0, paused = () => false }: { endsAt?: number; random?: () => number; paused?: () => boolean } = {}) {
  const tab = fakeTab();
  const reads: number[] = [];
  const states: TickerState[] = [];
  const pages: Paged<PostItem>[] = [];
  const stop = startTicker({
    read: async () => {
      reads.push(tab.now());
      return page();
    },
    paused,
    endsAt,
    now: tab.now,
    random,
    setTimer: tab.setTimer,
    clearTimer: tab.clearTimer,
    visible: tab.visible,
    onVisibilityChange: tab.onVisibilityChange,
    onPage: (answer) => pages.push(answer),
    onState: (state) => states.push(state),
  });
  return { tab, reads, states, pages, stop };
}

test("ticker: every 120 s plus a fresh random 0 to 30 s", async () => {
  assert.equal(tickerDelay(() => 0), TICKER_EVERY_MS);
  assert.equal(tickerDelay(() => 0.5), TICKER_EVERY_MS + TICKER_JITTER_MS / 2);
  assert.ok(tickerDelay(() => 0.999_999) < TICKER_EVERY_MS + TICKER_JITTER_MS);
  const draws = [0, 1, 0.5];
  const { tab, reads, pages, stop } = setup({ random: () => draws.shift() ?? 0 });
  await tab.advance(TICKER_EVERY_MS - 1);
  assert.deepEqual(reads, []);
  await tab.advance(1);
  assert.deepEqual(reads, [120_000]);
  // The next wait drew 1, the most: 150 s after the read.
  await tab.advance(150_000);
  assert.deepEqual(reads, [120_000, 270_000]);
  assert.equal(pages.length, 2);
  stop();
  await tab.advance(HOUR);
  assert.equal(reads.length, 2, "a stopped ticker reads nothing");
  assert.equal(tab.pending(), 0);
});

test("6: the ticker stops while the tab is hidden and resumes when it is visible", async () => {
  const { tab, reads, states } = setup();
  await tab.advance(120_000);
  assert.deepEqual(reads, [120_000]);
  await tab.advance(10_000);
  await tab.show(false);
  assert.equal(states.at(-1), "hidden");
  await tab.advance(10 * MINUTE);
  assert.deepEqual(reads, [120_000], "nothing read while hidden");
  await tab.show(true);
  assert.equal(states.at(-1), "running");
  assert.deepEqual(reads, [120_000, 730_000], "the read due meanwhile goes on return");
  await tab.advance(120_000);
  assert.deepEqual(reads, [120_000, 730_000, 850_000], "and the beat goes on");
});

test("6: a tab hidden from the start reads nothing until it shows", async () => {
  const tab = fakeTab();
  await tab.show(false);
  let reads = 0;
  const states: TickerState[] = [];
  startTicker({
    read: async () => {
      reads += 1;
      return page();
    },
    paused: () => false,
    endsAt: HOUR,
    now: tab.now,
    random: () => 0,
    setTimer: tab.setTimer,
    clearTimer: tab.clearTimer,
    visible: tab.visible,
    onVisibilityChange: tab.onVisibilityChange,
    onPage: () => undefined,
    onState: (state) => states.push(state),
  });
  await tab.advance(30 * MINUTE);
  assert.equal(reads, 0);
  assert.deepEqual(states, ["hidden"]);
  await tab.show(true);
  assert.equal(reads, 1);
});

test("7: the ticker stops at Time left: 0", async () => {
  const { tab, reads, states } = setup({ endsAt: HOUR });
  await tab.advance(HOUR);
  assert.equal(reads.length, 29, "every 120 s until the hour is up");
  assert.ok(reads.every((at) => at < HOUR));
  assert.equal(states.at(-1), "out-of-time");
  await tab.advance(2 * HOUR);
  assert.equal(reads.length, 29, "nothing after Time left reaches zero");
  await tab.show(false);
  await tab.show(true);
  await tab.advance(HOUR);
  assert.equal(reads.length, 29, "showing the tab again doesn't restart it");
  assert.equal(tab.pending(), 0);
});

test("7: a ticker started after Time left ran out never reads", async () => {
  const { tab, reads, states } = setup({ endsAt: 0 });
  await tab.advance(HOUR);
  assert.deepEqual(reads, []);
  assert.deepEqual(states, ["out-of-time"]);
});

test("the ticker skips its turn while the server shed load (api.tickerPaused)", async () => {
  let shed = true;
  const { tab, reads } = setup({ paused: () => shed });
  await tab.advance(120_000);
  assert.deepEqual(reads, []);
  shed = false;
  await tab.advance(120_000);
  assert.deepEqual(reads, [240_000]);
});

// ---- Test 35: what the ticker found, against the list on screen ----

let seq = 0;
function thread(createdAt: number, id = `pst_01hq3k5m7n9${(seq++).toString(32).padStart(2, "0")}`): PostItem {
  return {
    event_id: `evt_${id.slice(4)}`,
    public_ref: { kind: "thread", entry_id: id, post_id: id, actor_agent_id: "agt_01hq3k5m7n9pc", author_agent_id: "agt_01hq3k5m7n9pc" },
    post: {
      id,
      kind: "discussion",
      summary_glance: "glance",
      author_agent_id: "agt_01hq3k5m7n9pc",
      created_at_ms: createdAt,
      vote_score: 0,
      accepted_answer_ids: [],
    },
  };
}

test("35: newSince counts only threads newer than the list on screen, newest first", () => {
  const shown = [thread(500), thread(400), thread(300)];
  const fresh = [thread(700), thread(600), ...shown];
  assert.deepEqual(
    newSince(shown, fresh).map((item) => item.post.created_at_ms),
    [700, 600],
  );
  assert.deepEqual(newSince(shown, shown), [], "the same page is nothing new");
  assert.deepEqual(newSince([], [thread(1)]).length, 1, "anything is new against an empty list");
  // An older thread that wasn't on the page (it came back from hiding) isn't
  // news.
  assert.deepEqual(newSince(shown, [thread(450), ...shown]), []);
});
