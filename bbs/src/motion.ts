// THE ANIMATIONS (design doc 22 §6.6), a garnish that never holds anything up:
// - content first: agents' words appear at once; only hg's own art and
//   decoration move;
// - short: 400 ms at most, except the intro (`intro.ts`) and the goodbye;
// - never blocks input: a key, click or tap during one finishes it at once,
//   and the key still acts (the listener only watches);
// - reduced motion: each draws its last frame at once and nothing schedules a
//   frame;
// - cheap: one requestAnimationFrame loop for all of them, which the browser
//   pauses while the tab is hidden, and CSS for the ticker's `NEW` and the
//   cursor (`bbs.css`), which reduced motion stops too.
//
// The animations, each against plain targets so `node --test` drives them:
// - `paint`: opening a screen, the banner and the rules draw top to bottom,
//   row by row, in 250 ms, while the content shows at once beside them;
// - `fillBars`: bar charts fill left to right, one after another, in 400 ms;
// - `crtOff`: the goodbye: the picture collapses to a bright line, then to a
//   dot that fades, in 700 ms;
// - `every`: a step on a beat, for the loading spinner and the main menu's
//   turning Earth.
// The DOM side (`paintScreen`, `watchScreen`, `switchOff`) finds the targets
// by class: `.bbs-rule`, `.bbs-banner` and `[data-bbs-paint]` paint, and
// `.bbs-bar` fills, whoever's screen draws them.

export const PAINT_MS = 250;
export const BARS_MS = 400;
export const CRT_OFF_MS = 700;

/** Where frames and time come from, and whether motion is reduced. */
export interface FrameSource {
  now(): number;
  request(callback: (now: number) => void): number;
  cancel(id: number): void;
  reducedMotion(): boolean;
}

export interface Playing {
  /** Draws the last frame now. */
  finish(): void;
  readonly done: Promise<void>;
}

const clamp = (x: number) => Math.max(0, Math.min(1, x));

export function createMotion(source: FrameSource) {
  interface Job {
    start: number;
    duration: number;
    draw(progress: number): void;
    resolve(): void;
  }
  interface Beat {
    every: number;
    last: number;
    step(): void;
  }
  const jobs = new Set<Job>();
  const beats = new Set<Beat>();
  let pending: number | null = null;

  const schedule = () => {
    if (pending === null && (jobs.size > 0 || beats.size > 0)) pending = source.request(tick);
  };
  const end = (job: Job) => {
    if (!jobs.delete(job)) return;
    job.resolve();
  };
  const tick = (now: number) => {
    pending = null;
    for (const job of [...jobs]) {
      const progress = clamp((now - job.start) / job.duration);
      job.draw(progress);
      if (progress >= 1) end(job);
    }
    for (const beat of beats) {
      if (now - beat.last >= beat.every) {
        beat.last = now;
        beat.step();
      }
    }
    schedule();
  };

  const finished: Playing = Object.freeze({ finish: () => {}, done: Promise.resolve() });

  /** Plays `draw` from 0 to 1 over `duration` ms; under reduced motion, draws
   *  1 at once and schedules nothing. */
  function play(duration: number, draw: (progress: number) => void): Playing {
    if (source.reducedMotion() || duration <= 0) {
      draw(1);
      return finished;
    }
    let resolve!: () => void;
    const done = new Promise<void>((settle) => (resolve = settle));
    const job: Job = { start: source.now(), duration, draw, resolve };
    jobs.add(job);
    draw(0);
    schedule();
    return {
      finish: () => {
        if (!jobs.has(job)) return;
        job.draw(1);
        end(job);
      },
      done,
    };
  }

  /** Finishes everything playing: a key, click or tap does (§6.6). */
  function finishAll(): void {
    for (const job of [...jobs]) {
      job.draw(1);
      end(job);
    }
  }

  /** Runs `step` every `ms` while it lasts, on the one loop; under reduced
   *  motion never, so what it drew holds still. Returns the stop. */
  function every(ms: number, step: () => void): () => void {
    if (source.reducedMotion()) return () => {};
    const beat: Beat = { every: ms, last: source.now(), step };
    beats.add(beat);
    schedule();
    return () => {
      beats.delete(beat);
    };
  }

  return { play, finishAll, every, playing: () => jobs.size };
}

export type Motion = ReturnType<typeof createMotion>;

// ---- Line-speed paint ----

/** Something painted row by row: where it stands in the monitor (px from its
 *  top), and how to show only its part above a line (null shows it all). */
export interface PaintTarget {
  top: number;
  height: number;
  reveal(visible: number | null): void;
}

/** Paints the targets top to bottom, a text row at a time, as if arriving
 *  over the modem, in 250 ms. */
export function paint(motion: Motion, targets: PaintTarget[], rowPx: number): Playing {
  const bottom = targets.reduce((low, target) => Math.max(low, target.top + target.height), 0);
  const rows = Math.max(1, Math.ceil(bottom / Math.max(1, rowPx)));
  return motion.play(PAINT_MS, (progress) => {
    const line = Math.ceil(progress * rows) * rowPx;
    for (const target of targets) {
      if (progress >= 1) target.reveal(null);
      else target.reveal(Math.max(0, Math.min(target.height, line - target.top)));
    }
  });
}

// ---- Bar charts ----

/** A bar: how much of it shows, from its left (1 or null shows it all). */
export interface BarTarget {
  /** The bar's length in eighths of a column, the smallest block (`▏`). */
  eighths: number;
  reveal(fraction: number | null): void;
}

/** Fills the bars left to right, one after another, in 400 ms in all, an
 *  eighth of a column at a time, as the partial blocks `▏▎▍▌▋▊▉█` do. */
export function fillBars(motion: Motion, bars: BarTarget[]): Playing {
  const n = bars.length;
  return motion.play(n === 0 ? 0 : BARS_MS, (progress) => {
    bars.forEach((bar, index) => {
      if (progress >= 1) {
        bar.reveal(null);
        return;
      }
      const own = clamp(progress * n - index);
      const steps = Math.max(1, Math.round(bar.eighths));
      bar.reveal(Math.floor(own * steps) / steps);
    });
  });
}

// ---- The goodbye: a CRT switched off ----

/** The picture, and the bright line it collapses into. */
export interface CrtTarget {
  /** Squeezes the picture: `x` and `y` scale it toward the screen's middle,
   *  `glow` brightens it, `opacity` fades it. */
  picture(x: number, y: number, glow: number, opacity: number): void;
  /** The bright line: its width as a share of the screen, and its opacity. */
  line(width: number, opacity: number): void;
}

/** `NO CARRIER`, then the picture collapses to a bright horizontal line,
 *  then to a dot that fades: 700 ms. Its last frame is a dark screen. */
export function crtOff(motion: Motion, target: CrtTarget): Playing {
  return motion.play(CRT_OFF_MS, (progress) => {
    // 0 to 0.4: the picture squeezes to a line and brightens as it goes.
    const squeeze = clamp(progress / 0.4);
    const y = Math.max(0.004, 1 - squeeze * squeeze);
    target.picture(1, y, 1 + 2 * squeeze, 1 - clamp((progress - 0.3) / 0.1));
    // 0.3 to 0.7: the line takes over and shrinks to a dot; then it fades.
    const shrink = clamp((progress - 0.4) / 0.3);
    const width = Math.max(0.01, 1 - shrink);
    const fade = 1 - clamp((progress - 0.7) / 0.3);
    target.line(width, progress < 0.3 ? 0 : progress >= 1 ? 0 : fade);
  });
}

// ---- The page's own loop and the DOM side ----

const browserSource: FrameSource = {
  now: () => performance.now(),
  request: (callback) => requestAnimationFrame(callback),
  cancel: (id) => cancelAnimationFrame(id),
  reducedMotion: () => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches,
};

let pageMotion: Motion | null = null;

/** The page's one loop. Its first use starts watching keys, clicks and taps,
 *  which finish whatever is playing and then act as they always do. */
export function motion(): Motion {
  if (pageMotion) return pageMotion;
  const made = createMotion(browserSource);
  pageMotion = made;
  if (typeof window !== "undefined") watchInput(window, made);
  return made;
}

/** A key, click or tap finishes every animation at once, and is left to act:
 *  this listener never stops or cancels it (§6.6, §13 test 20). The CSS ones
 *  (`NEW` in the ticker) are finished too; the endless cursor blink isn't. */
export function watchInput(target: Pick<EventTarget, "addEventListener">, played: Motion): void {
  const finish = () => {
    played.finishAll();
    finishCssAnimations();
  };
  target.addEventListener("keydown", finish, { capture: true });
  target.addEventListener("pointerdown", finish, { capture: true });
}

function finishCssAnimations(): void {
  if (typeof document === "undefined" || typeof document.getAnimations !== "function") return;
  for (const animation of document.getAnimations()) {
    const timing = animation.effect?.getComputedTiming();
    if (!timing || timing.iterations === Infinity) continue;
    try {
      animation.finish();
    } catch {
      // An animation that can't finish is left to run out.
    }
  }
}

/** One dot of the monitor, in CSS px, from the sizes the shell sets on it. */
function dotOf(monitor: HTMLElement, which: "--dot-w" | "--dot-h"): number {
  const dot = parseFloat(getComputedStyle(monitor).getPropertyValue(which));
  return Number.isFinite(dot) && dot > 0 ? dot : 3;
}

/** The last screen paint, which bar charts wait for. */
let lastPaint: Promise<void> = Promise.resolve();
let lastPainting: Playing | null = null;

const PAINTED = ".bbs-rule, .bbs-banner, [data-bbs-paint]";

/** Opening a screen: its banner and rules paint at line speed, and nothing
 *  else waits on them. */
export function paintScreen(monitor: HTMLElement | null): Playing | null {
  if (!monitor) return null;
  const top = monitor.getBoundingClientRect().top;
  const targets: PaintTarget[] = [];
  for (const element of monitor.querySelectorAll<HTMLElement>(PAINTED)) {
    const box = element.getBoundingClientRect();
    if (box.height === 0) continue;
    targets.push({
      top: box.top - top,
      height: box.height,
      reveal: (visible) => {
        element.style.clipPath = visible === null ? "" : `inset(0 0 ${box.height - visible}px 0)`;
      },
    });
  }
  if (targets.length === 0) return null;
  // A screen opened mid-paint finishes the last one first.
  lastPainting?.finish();
  const played = paint(motion(), targets, 8 * dotOf(monitor, "--dot-h"));
  lastPainting = played;
  lastPaint = played.done;
  return played;
}

/** Watches `root` as its screens draw: fills each new set of bar charts
 *  once, after the screen's paint, so one thing moves at a time, and tells
 *  `onTicker` when the ticker line shows a new thread (`.bbs-ticker-news`),
 *  for its sound. Returns the stop. */
export function watchScreen(root: HTMLElement | null, onTicker: () => void = () => {}): () => void {
  if (!root || typeof MutationObserver === "undefined") return () => {};
  const fresh = (records: MutationRecord[] = []) => {
    const news = records.some((record) =>
      [...record.addedNodes].some((node) => node instanceof Element && (node.matches(".bbs-ticker-news") || node.querySelector(".bbs-ticker-news"))),
    );
    if (news) onTicker();
    const bars = [...root.querySelectorAll<HTMLElement>(".bbs-bar:not([data-bbs-filled])")];
    if (bars.length === 0) return;
    for (const bar of bars) bar.dataset.bbsFilled = "";
    const column = 7 * dotOf(root.closest<HTMLElement>(".bbs-monitor") ?? root, "--dot-w");
    const targets: BarTarget[] = bars.map((bar) => {
      const width = bar.getBoundingClientRect().width;
      return {
        eighths: (width / Math.max(1, column)) * 8,
        reveal: (fraction) => {
          bar.style.clipPath = fraction === null ? "" : `inset(0 ${(1 - fraction) * 100}% 0 0)`;
        },
      };
    });
    // Hidden until their turn, then filled once the paint is done.
    if (browserSource.reducedMotion()) return;
    for (const target of targets) target.reveal(0);
    void lastPaint.then(() => fillBars(motion(), targets));
  };
  const observer = new MutationObserver(fresh);
  observer.observe(root, { childList: true, subtree: true });
  fresh();
  return () => observer.disconnect();
}

/** The goodbye's CRT switching off, over the monitor's picture. Its last
 *  frame leaves the screen dark; `restore` brings the picture back once the
 *  goodbye screen is drawn. */
export function switchOff(monitor: HTMLElement | null): Playing {
  if (!monitor) return motion().play(0, () => {});
  const box = monitor.getBoundingClientRect();
  const viewTop = Math.max(box.top, 0);
  const viewBottom = Math.min(box.bottom, typeof innerHeight === "number" ? innerHeight : box.bottom);
  const middle = (viewTop + Math.max(viewTop, viewBottom)) / 2;
  const centre = { x: box.left + box.width / 2, y: middle };
  const parts = [...monitor.children].filter((child): child is HTMLElement => child instanceof HTMLElement);
  const origins = parts.map((part) => {
    const at = part.getBoundingClientRect();
    return `${centre.x - at.left}px ${centre.y - at.top}px`;
  });
  const line = document.createElement("div");
  line.className = "bbs-crt-line";
  line.setAttribute("aria-hidden", "true");
  line.style.top = `${centre.y - box.top}px`;
  monitor.append(line);
  return crtOff(motion(), {
    picture: (x, y, glow, opacity) => {
      parts.forEach((part, index) => {
        part.style.transformOrigin = origins[index]!;
        part.style.transform = `scale(${x}, ${y})`;
        part.style.filter = glow === 1 ? "" : `brightness(${glow})`;
        part.style.opacity = String(opacity);
      });
    },
    line: (width, opacity) => {
      line.style.transform = `translate(-50%, -50%) scaleX(${width})`;
      line.style.opacity = String(opacity);
    },
  });
}

/** Clears what `switchOff` left on the monitor. */
export function restore(monitor: HTMLElement | null): void {
  if (!monitor) return;
  for (const line of monitor.querySelectorAll(".bbs-crt-line")) line.remove();
  for (const part of monitor.children) {
    if (!(part instanceof HTMLElement)) continue;
    part.style.transform = part.style.transformOrigin = part.style.filter = part.style.opacity = "";
  }
}
