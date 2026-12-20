// The animations (design doc 22 §6.6; §13 tests 19 and 20): the one frame
// loop, the line-speed paint, the bar charts, the goodbye's CRT and the
// spinner's beat; under reduced motion each shows its last frame and nothing
// schedules a frame; a key during the paint finishes it and still acts.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  BARS_MS,
  CRT_OFF_MS,
  PAINT_MS,
  createMotion,
  crtOff,
  fillBars,
  paint,
  watchInput,
  type BarTarget,
  type FrameSource,
  type PaintTarget,
} from "./motion.ts";

/** Frames that run only when the test steps them, and count requests. */
function fakeFrames(reduced = false) {
  let now = 0;
  let requested = 0;
  let pending: ((now: number) => void) | null = null;
  const source: FrameSource = {
    now: () => now,
    request: (callback) => {
      requested += 1;
      pending = callback;
      return requested;
    },
    cancel: () => {
      pending = null;
    },
    reducedMotion: () => reduced,
  };
  return {
    source,
    requested: () => requested,
    /** Runs the frames of the next `ms`, 16 ms apart. */
    step(ms: number) {
      const end = now + ms;
      while (now < end && pending) {
        now = Math.min(end, now + 16);
        const run = pending;
        pending = null;
        run(now);
      }
      now = end;
    },
  };
}

function paintTargets() {
  const shown = new Map<string, number | null>();
  const target = (name: string, top: number, height: number): PaintTarget => ({
    top,
    height,
    reveal: (visible) => void shown.set(name, visible),
  });
  // The panel's rules, a three-row banner, the bottom rule: rows of 24 px.
  return { shown, targets: [target("top rule", 0, 24), target("banner", 96, 72), target("rule", 48, 24), target("bottom", 600, 24)] };
}

function barTargets(n: number) {
  const shown: (number | null)[] = Array(n).fill(undefined);
  const bars: BarTarget[] = Array.from({ length: n }, (_, i) => ({
    eighths: 80,
    reveal: (fraction) => void (shown[i] = fraction),
  }));
  return { shown, bars };
}

function crtTarget() {
  const state = { picture: [1, 1, 1, 1] as number[], line: [0, 0] as number[] };
  return {
    state,
    target: {
      picture: (x: number, y: number, glow: number, opacity: number) => void (state.picture = [x, y, glow, opacity]),
      line: (width: number, opacity: number) => void (state.line = [width, opacity]),
    },
  };
}

// ---- The loop and its animations ----

test("6.6: the paint draws top to bottom, row by row, and is whole after 250 ms", () => {
  const frames = fakeFrames();
  const motion = createMotion(frames.source);
  const { shown, targets } = paintTargets();
  const playing = paint(motion, targets, 24);
  // At its start nothing of the decoration shows yet.
  assert.equal(shown.get("top rule"), 0);
  frames.step(60);
  assert.equal(shown.get("top rule"), 24, "the top row is in");
  assert.equal(shown.get("bottom"), 0, "the bottom rule waits for its row");
  const banner = shown.get("banner");
  assert.ok(banner === 0 || (typeof banner === "number" && banner % 24 === 0), "whole rows only");
  frames.step(PAINT_MS);
  for (const [name, visible] of shown) assert.equal(visible, null, `${name} shows whole`);
  assert.equal(motion.playing(), 0);
  return playing.done;
});

test("6.6: bar charts fill left to right, one after another, in 400 ms, an eighth of a column at a time", () => {
  const frames = fakeFrames();
  const motion = createMotion(frames.source);
  const { shown, bars } = barTargets(4);
  fillBars(motion, bars);
  frames.step(BARS_MS / 4 + 20);
  assert.ok((shown[0] ?? 0) > 0.9, `the first is nearly full: ${shown[0]}`);
  assert.ok((shown[1] ?? 0) < 0.3, `the second has only begun: ${shown[1]}`);
  assert.equal(shown[3], 0, "the last waits its turn");
  for (const fraction of shown) assert.ok(fraction === null || Number.isInteger((fraction as number) * 80), "in eighths");
  frames.step(BARS_MS);
  assert.deepEqual(shown, [null, null, null, null]);
});

test("6.6: the goodbye collapses the picture to a line, then a dot that fades, in 700 ms, ending dark", () => {
  const frames = fakeFrames();
  const motion = createMotion(frames.source);
  const { state, target } = crtTarget();
  crtOff(motion, target);
  frames.step(CRT_OFF_MS * 0.38);
  assert.ok(state.picture[1]! < 0.2, "squeezed toward a line");
  assert.ok(state.picture[2]! > 2, "brightened");
  frames.step(CRT_OFF_MS * 0.27);
  assert.ok(state.line[0]! < 0.3 && state.line[1]! > 0.5, "a bright dot");
  frames.step(CRT_OFF_MS);
  assert.equal(state.picture[3], 0, "the picture is gone");
  assert.equal(state.line[1], 0, "the dot faded");
});

test("6.6: the spinner's beat steps on the loop, and stops when told", () => {
  const frames = fakeFrames();
  const motion = createMotion(frames.source);
  let turns = 0;
  const stop = motion.every(120, () => (turns += 1));
  frames.step(500);
  assert.ok(turns >= 3 && turns <= 4, String(turns));
  stop();
  const before = turns;
  frames.step(500);
  assert.equal(turns, before);
});

// ---- Test 19 ----

test("19: under reduced motion every animation renders its last frame and nothing schedules a frame", async () => {
  const frames = fakeFrames(true);
  const motion = createMotion(frames.source);

  const painted = paintTargets();
  await paint(motion, painted.targets, 24).done;
  for (const [name, visible] of painted.shown) assert.equal(visible, null, `${name} shows whole`);

  const filled = barTargets(3);
  await fillBars(motion, filled.bars).done;
  assert.deepEqual(filled.shown, [null, null, null]);

  const crt = crtTarget();
  await crtOff(motion, crt.target).done;
  assert.equal(crt.state.picture[3], 0, "the goodbye's last frame: dark");

  let turns = 0;
  motion.every(120, () => (turns += 1));
  frames.step(1_000);
  assert.equal(turns, 0, "the spinner holds still");

  assert.equal(frames.requested(), 0, "no frame was asked for");
  assert.equal(motion.playing(), 0);
});

test("19: under reduced motion the CSS animations (the ticker's NEW, the cursor) hold still", () => {
  const css = readFileSync(new URL("./bbs.css", import.meta.url), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
  // Every rule with an animation, outside the reduced-motion blocks...
  const reduced: string[] = [];
  const outside = css.replace(/@media \(prefers-reduced-motion: reduce\)\s*\{((?:[^{}]*\{[^{}]*\})*)\s*\}/g, (_, body: string) => {
    reduced.push(body);
    return "";
  });
  const animated = [...outside.matchAll(/([^{}]+)\{[^{}]*\banimation\s*:\s*(?!none)[^;{}]+;[^{}]*\}/g)]
    .flatMap((match) => match[1]!.split(","))
    .map((selector) => selector.trim())
    .filter((selector) => selector && !selector.startsWith("@") && !/^(from|to|\d)/.test(selector));
  assert.ok(animated.length >= 3, animated.join(" | "));
  // ...is stopped inside one.
  const stopped = reduced
    .flatMap((body) => [...body.matchAll(/([^{}]+)\{[^{}]*\banimation\s*:\s*none[^{}]*\}/g)])
    .flatMap((match) => match[1]!.split(","))
    .map((selector) => selector.trim());
  for (const selector of animated) assert.ok(stopped.includes(selector), `${selector} still moves under reduced motion`);
});

// ---- Test 20 ----

test("20: a key pressed during line-speed paint finishes the paint and acts on the key", () => {
  const frames = fakeFrames();
  const motion = createMotion(frames.source);
  const page = new EventTarget();
  watchInput(page, motion);
  // The shell's own key handler, which the paint must not stand in front of.
  const acted: string[] = [];
  page.addEventListener("keydown", (event) => acted.push((event as Event & { key: string }).key));

  const { shown, targets } = paintTargets();
  paint(motion, targets, 24);
  frames.step(40);
  assert.equal(motion.playing(), 1, "mid-paint");
  assert.notEqual(shown.get("bottom"), null);

  const key = Object.assign(new Event("keydown", { cancelable: true }), { key: "c" });
  page.dispatchEvent(key);
  assert.equal(motion.playing(), 0, "the paint is finished");
  for (const [name, visible] of shown) assert.equal(visible, null, `${name} shows whole`);
  assert.deepEqual(acted, ["c"], "the key went on to act");
  assert.equal(key.defaultPrevented, false);

  // A click or tap finishes it the same way.
  paint(motion, paintTargets().targets, 24);
  page.dispatchEvent(new Event("pointerdown"));
  assert.equal(motion.playing(), 0);
});
