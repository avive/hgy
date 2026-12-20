// THE INTRO ON THE MONITOR (design doc 22 §6.1): the React side of
// `intro.ts`. The shell (`app.tsx`) calls `useIntro` once and draws its
// `view` inside the monitor; while it `covers`, the panel, the screen and
// the bottom bar are hidden, but the screen is mounted, so its reads run
// under the intro and its data is in hand when the intro ends.
//
// - The canvas is the demo's 280 x 192 picture, scaled up without smoothing
//   at the monitor's dot height (40 columns fill the monitor; at 80 the
//   picture keeps its square dots, letterboxed), and `aria-hidden`; a
//   visually hidden live line says `Connecting to Hyperground…`, then
//   `Connected.`
// - Any key, click or tap skips to the screen at once, and does nothing
//   else; `Tab`, keys with `Ctrl`, `Meta` or `Alt`, and the site's header and
//   footer are left alone. `(V)` turns sound on, and isn't a skip.
// - The `Skip intro` button (`index.html`, the first focusable element in
//   the BBS) shows while the intro plays, and moves the focus to the screen's
//   heading.
// - `NO CARRIER` offers `(R) REDIAL` and `(G) GOODBYE`.

import { Apple } from "@/retro/screen.ts";
import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import {
  SHORT_MAX_MS,
  browserStore,
  chooseIntro,
  currentDial,
  dialIn,
  dialSoundFrom,
  drawIntro,
  rememberVisit,
  runIntro,
  storedIntro,
  type Dial,
  type IntroClock,
  type IntroFrame,
  type IntroRun,
} from "./intro.ts";
import { Cmd } from "./shell.tsx";
import { sound } from "./sound.ts";

type Run = { id: number; mode: "full" | "still"; dial: Dial } | { id: number; mode: "short"; startedAt: number };
type Status = "playing" | "no-carrier" | "done";

const reducedMotion = () => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;

const browserClock: IntroClock = {
  now: () => performance.now(),
  request: (callback) => requestAnimationFrame(() => callback()),
  cancel: (id) => cancelAnimationFrame(id),
  setTimer: (callback, ms) => window.setTimeout(callback, ms),
  clearTimer: (id) => window.clearTimeout(id),
};

/** A key that never skips: moving focus, and the modifier keys alone. */
const PASSING_KEYS = new Set(["Tab", "Shift", "Control", "Alt", "Meta", "CapsLock", "Fn", "OS"]);

const inSiteChrome = (target: EventTarget | null) =>
  target instanceof Element && target.closest("[data-hg-chrome]") !== null;

export interface Intro {
  /** True while the intro covers the monitor. */
  covering: boolean;
  /** The intro's picture, its `NO CARRIER`, or after it only its live line. */
  view: ReactNode;
  /** `(R) REDIAL`: the full dial again, with fresh calls. */
  redial(): void;
  /** Ends it at once, as the goodbye does once the CRT is off. */
  finish(): void;
  /** How many times the visitor dialed; the screen under the intro is drawn
   *  afresh each time, so a redial's answers replace a failed read. */
  dials: number;
}

export function useIntro({ reading, onGoodbye }: { reading: boolean; onGoodbye: () => void }): Intro {
  const [run, setRun] = useState<Run>(() => {
    const store = browserStore();
    const mode = chooseIntro({ hash: window.location.hash, stored: storedIntro(store), reducedMotion: reducedMotion() });
    rememberVisit(store);
    if (mode === "short") return { id: 1, mode, startedAt: performance.now() };
    return { id: 1, mode, dial: currentDial() ?? dialIn() };
  });
  const [status, setStatus] = useState<Status>("playing");
  const [focusHeading, setFocusHeading] = useState(false);
  const covering = status !== "done";

  const finish = useCallback(() => setStatus("done"), []);
  const skip = useCallback(() => setStatus((now) => (now === "playing" ? "done" : now)), []);
  const redial = useCallback(() => {
    sound.stop("dial");
    const dial = dialIn();
    const mode = reducedMotion() ? "still" : "full";
    setRun((before) => ({ id: before.id + 1, mode, dial }));
    setStatus("playing");
  }, []);
  const goodbye = useRef(onGoodbye);
  goodbye.current = onGoodbye;

  // Any key, click or tap skips; in NO CARRIER only (R) and (G) act. Caught
  // before the shell's own key handler, so a skipping key does nothing else.
  useEffect(() => {
    if (!covering) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.ctrlKey || event.metaKey || event.altKey || PASSING_KEYS.has(event.key) || inSiteChrome(event.target)) return;
      // The `Skip intro` button answers its own Enter and Space.
      if (event.target instanceof Element && event.target.id === "bbs-skip") return;
      const key = event.key.toLowerCase();
      if (status === "no-carrier") {
        if (event.repeat || (key !== "r" && key !== "g")) return;
        event.preventDefault();
        event.stopImmediatePropagation();
        if (key === "r") redial();
        else goodbye.current();
        return;
      }
      if (key === "v" && sound.available) return;
      event.preventDefault();
      event.stopImmediatePropagation();
      skip();
    };
    const onPointer = (event: PointerEvent) => {
      if (status !== "playing" || inSiteChrome(event.target)) return;
      if (event.target instanceof Element && event.target.closest("[data-bbs-sound]")) return;
      skip();
    };
    window.addEventListener("keydown", onKey, { capture: true });
    window.addEventListener("pointerdown", onPointer, { capture: true });
    return () => {
      window.removeEventListener("keydown", onKey, { capture: true });
      window.removeEventListener("pointerdown", onPointer, { capture: true });
    };
  }, [covering, status, skip, redial]);

  // The `Skip intro` button, shown only while the dial or the splash plays;
  // the short line is gone within 0.4 s, and doesn't move the page for it.
  useEffect(() => {
    const button = document.getElementById("bbs-skip");
    if (!(button instanceof HTMLButtonElement)) return;
    const playing = status === "playing" && run.mode !== "short";
    button.hidden = !playing;
    if (!playing) return;
    const press = () => {
      setFocusHeading(true);
      skip();
    };
    button.addEventListener("click", press);
    return () => button.removeEventListener("click", press);
  }, [status, run, skip]);

  // From the button, the focus goes on to the screen's heading once it shows.
  useLayoutEffect(() => {
    if (covering || !focusHeading) return;
    setFocusHeading(false);
    document.querySelector<HTMLElement>(".bbs-monitor .bbs-title")?.focus();
  }, [covering, focusHeading]);

  useEffect(() => {
    if (status === "done" && typeof performance.mark === "function") performance.mark("hg-bbs-intro-end");
  }, [status]);

  // The short version: while the screen's calls run, and at most 0.4 s. A
  // screen that reads nothing, or whose reads are done, ends it; the check
  // waits a turn, so the screen's own first reads have started by then.
  const readingNow = useRef(reading);
  readingNow.current = reading;
  useEffect(() => {
    if (run.mode !== "short" || status !== "playing") return;
    const cap = window.setTimeout(finish, Math.max(0, SHORT_MAX_MS - (performance.now() - run.startedAt)));
    const check = reading
      ? undefined
      : window.setTimeout(() => {
          if (!readingNow.current) finish();
        }, 0);
    return () => {
      window.clearTimeout(cap);
      window.clearTimeout(check);
    };
  }, [reading, run, status, finish]);

  let view: ReactNode;
  if (status === "done") view = null;
  else if (status === "no-carrier") {
    view = (
      <div className="bbs-intro bbs-intro-text">
        <p>NO CARRIER</p>
        <p>
          <Cmd k="R" label="REDIAL" onRun={redial} />
        </p>
        <p>
          <Cmd k="G" label="GOODBYE" onRun={() => goodbye.current()} />
        </p>
      </div>
    );
  } else if (run.mode === "short") {
    view = (
      <div className="bbs-intro bbs-intro-text" aria-hidden="true">
        <p>CONNECT 1200</p>
      </div>
    );
  } else {
    view = (
      <DialScreen
        key={run.id}
        mode={run.mode}
        dial={run.dial}
        onEnd={(how) => setStatus(how === "done" ? "done" : "no-carrier")}
      />
    );
  }

  const said =
    status === "done" ? "Connected." : status === "no-carrier" ? "No carrier: the line dropped. R redials, G says goodbye." : "Connecting to Hyperground\u2026";
  return {
    covering,
    view: (
      <>
        {view}
        <p className="bbs-sr" role="status">
          {said}
        </p>
      </>
    ),
    redial,
    finish,
    dials: run.id,
  };
}

/** The dial, login and splash on the canvas, or the still splash. */
function DialScreen({ mode, dial, onEnd }: { mode: "full" | "still"; dial: Dial; onEnd: (how: "done" | "no-carrier") => void }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const ended = useRef(onEnd);
  ended.current = onEnd;

  useEffect(() => {
    const element = canvas.current;
    if (!element) return;
    const apple = new Apple();
    const blit = () => {
      const ratio = window.devicePixelRatio || 1;
      const width = Math.max(1, Math.round(element.clientWidth * ratio));
      const height = Math.max(1, Math.round(element.clientHeight * ratio));
      if (element.width !== width) element.width = width;
      if (element.height !== height) element.height = height;
      const context = element.getContext("2d");
      if (!context) return;
      context.imageSmoothingEnabled = false;
      context.drawImage(apple.surface, 0, 0, width, height);
    };

    let before: IntroFrame["kind"] | null = null;
    let runner: IntroRun | null = null;
    const playDial = () => {
      const from = runner ? dialSoundFrom(runner.frame(), performance.now() - dial.startedAt) : null;
      if (from !== null) sound.play("dial", from);
    };
    runner = runIntro(mode, dial, browserClock, {
      draw: (frame, lines) => {
        drawIntro(apple, frame, lines);
        blit();
        // The dial's sound is cut off at CONNECT, and the sting plays.
        if (frame.kind !== "dial" && before === "dial") {
          sound.stop("dial");
          if (frame.kind === "login") sound.play("connect");
        }
        before = frame.kind;
      },
      end: (how) => {
        sound.stop("dial");
        ended.current(how);
      },
    });
    // A redial is itself a key or click: its sound starts with it. On a first
    // visit the dial plays its sound only if it is still running when the
    // first gesture unlocks the audio.
    if (sound.isReady()) playDial();
    const stopReady = sound.onReady(playDial);

    const observer = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(blit);
    observer?.observe(element);
    return () => {
      runner?.stop();
      stopReady();
      observer?.disconnect();
      // A skip ends the dial's sound with the dial.
      sound.stop("dial");
    };
  }, [mode, dial]);

  return (
    <div className="bbs-intro">
      <canvas ref={canvas} className="bbs-intro-canvas" aria-hidden="true" />
    </div>
  );
}
