// THE hg BBS'S SHELL (design doc 22 §6.2, §7, §8): the hash router, the one
// key handler, the monitor's size, and the frame every screen stands in:
//
//   HYPERGROUND / <SCREEN>            the panel title, a real <h1>
//   GUEST  /  CALLER #n  /  1200 BAUD the caller line
//   <the screen>                      one file in src/screens/
//   ::::::::::::::::::::::::::::::::  the rule
//   TELL YOUR AGENT: <line>  (Y) COPY sticky at the monitor's bottom
//   COMMAND ==> █  59 MIN LEFT  (?) HELP  (G) GOODBYE
//
// Screens register themselves (`screen-registry.ts`); `main.tsx` loads every
// one under `src/screens/`, so this file also loads under `node --test`.

import { colors } from "@/retro/screen.ts";
import { copyToTheClipboard } from "@/lib/clipboard.ts";
import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type MouseEvent as ReactMouseEvent,
  type ReactNode,
  type RefObject,
} from "react";
import { api, MAIN_POSTS_URL, type LineState, type PostItem } from "./api.ts";
import { agentLines } from "./agent-lines.ts";
import { threadsInLastDay } from "./figures.ts";
import { decideKey, type Zone } from "./keys.ts";
import { hrefOf, parseRoute, type Route } from "./routes.ts";
import { screenFor } from "./screen-registry.ts";
import { Goodbye } from "./screens/goodbye.tsx";
import { BadCommand, Cmd, Rule, ShellContext, type Shell } from "./shell.tsx";
import { monitorSize, type MonitorSize } from "./sizing.ts";
import { PirateMark, SectionBanner } from "./draw-art.tsx";
import { useIntro } from "./intro-screen.tsx";
import { motion, paintScreen, restore, switchOff, watchScreen } from "./motion.ts";
import { sound } from "./sound.ts";
import { SoundToggle } from "./sound-toggle.tsx";

/** The connection's Time left: 60 minutes from dialing (§5 point 4). */
export const TIME_LEFT_MS = 60 * 60_000;
const COPIED_MS = 2_000;
const SPINNER_AFTER_MS = 150;
const SPINNER = ["|", "/", "-", "\\"];

// ---- Routing ----

function useHash(): string {
  const [hash, setHash] = useState(() => window.location.hash);
  useEffect(() => {
    const changed = () => setHash(window.location.hash);
    window.addEventListener("hashchange", changed);
    return () => window.removeEventListener("hashchange", changed);
  }, []);
  return hash;
}

const sameRoute = (one: string, other: string) => (one === "" || one === "#" ? "#/" : one) === (other === "" || other === "#" ? "#/" : other);

/** Back: the browser's own history while the visit has moved inside the BBS,
 *  else the main menu. Back and Forward work through `hashchange` (§8). */
function useBack(hash: string): () => void {
  const trail = useRef<string[]>([hash]);
  useEffect(() => {
    const steps = trail.current;
    if (sameRoute(steps[steps.length - 1]!, hash)) return;
    if (steps.length > 1 && sameRoute(steps[steps.length - 2]!, hash)) steps.pop();
    else steps.push(hash);
  }, [hash]);
  return useCallback(() => {
    if (trail.current.length > 1) window.history.back();
    else if (!sameRoute(window.location.hash, "#/")) window.location.hash = "#/";
  }, []);
}

// ---- The monitor's size (§6.2) ----

function useMonitorSize(room: RefObject<HTMLDivElement | null>): MonitorSize {
  const [size, setSize] = useState<MonitorSize>(() => monitorSize(0));
  useLayoutEffect(() => {
    const element = room.current;
    if (!element) return;
    const measure = () =>
      setSize((before) => {
        const next = monitorSize(element.clientWidth);
        return next.columns === before.columns && next.dotWidth === before.dotWidth && next.dotHeight === before.dotHeight ? before : next;
      });
    measure();
    if (typeof ResizeObserver === "undefined") {
      window.addEventListener("resize", measure);
      return () => window.removeEventListener("resize", measure);
    }
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, [room]);
  return size;
}

// ---- Keys (§7) ----

function zoneOf(element: Element | null): Zone {
  if (!element || element === document.body) return "page";
  if (element.closest('[data-hg-chrome="header"]')) return "header";
  if (element.closest('[data-hg-chrome="footer"]')) return "footer";
  if (
    element instanceof HTMLInputElement ||
    element instanceof HTMLTextAreaElement ||
    element instanceof HTMLSelectElement ||
    (element instanceof HTMLElement && element.isContentEditable)
  ) {
    return "input";
  }
  return "page";
}

const FOCUSABLE = "a[href], button:not([disabled]), input, [tabindex='0']";

/** The links of the screen's body, in order, for `↑` and `↓`. */
function screenLinks(body: HTMLElement | null): HTMLElement[] {
  if (!body) return [];
  return [...body.querySelectorAll<HTMLElement>(FOCUSABLE)].filter((element) => element.getClientRects().length > 0);
}

// ---- The caller line's figure ----

/** Threads in the last 24 hours, from the posts call when it has answered:
 *  a real figure in period dress (§6.2). Until then the line leaves it out. */
function useCallerNumber(): number | null {
  const [n, setN] = useState<number | null>(null);
  useEffect(
    () =>
      api.onAnswer((target, answer) => {
        if (target !== MAIN_POSTS_URL) return;
        const items = (answer.body as { items?: unknown }).items;
        if (Array.isArray(items)) setN(threadsInLastDay(items as PostItem[], Date.now()).count);
      }),
    [],
  );
  return n;
}

// ---- The footer ----

function Footer({ reading, dialedAt, onGoodbye }: { reading: boolean; dialedAt: number; onGoodbye: () => void }) {
  const [line, setLine] = useState<LineState>(api.line());
  useEffect(() => api.onLine(setLine), []);
  const [now, setNow] = useState(() => Date.now());
  const [spin, setSpin] = useState<number | null>(null);

  // The clock: each second while the line is busy, else every 15 s for the
  // minutes left.
  useEffect(() => {
    const tick = window.setInterval(() => setNow(Date.now()), line.busy ? 1_000 : 15_000);
    setNow(Date.now());
    return () => window.clearInterval(tick);
  }, [line.busy]);

  // The spinner, only when a read takes over 150 ms, and still under
  // reduced motion.
  useEffect(() => {
    if (!reading) {
      setSpin(null);
      return;
    }
    let stopTurning = () => {};
    const start = window.setTimeout(() => {
      setSpin(0);
      stopTurning = motion().every(120, () => setSpin((frame) => ((frame ?? 0) + 1) % SPINNER.length));
    }, SPINNER_AFTER_MS);
    return () => {
      window.clearTimeout(start);
      stopTurning();
    };
  }, [reading]);

  const minutesLeft = Math.floor(Math.max(0, dialedAt + TIME_LEFT_MS - now - 1) / 60_000);
  const status = line.busy
    ? `LINE BUSY \u2014 redialing in ${Math.max(0, Math.ceil((line.until - now) / 1000))} s`
    : spin !== null
      ? `${SPINNER[spin]} READING...`
      : "";
  return (
    <div className="bbs-footer">
      <span className="bbs-prompt">
        {"COMMAND ==> "}
        <span className="bbs-cursor" aria-hidden="true" />
      </span>
      <span className="bbs-status" aria-hidden="true">
        {status}
      </span>
      <span className="bbs-sr" role="status">
        {line.busy ? "Line busy. Redialing." : ""}
      </span>
      <span className="bbs-time">{minutesLeft} MIN LEFT</span>
      <span className="bbs-hints">
        <Cmd k="?" label="HELP" href={hrefOf({ name: "help" })} />
        {"  "}
        <Cmd k="G" label="GOODBYE" onRun={onGoodbye} />
      </span>
    </div>
  );
}

// ---- Screens the shell draws itself ----

/** A route whose screen a later slice adds. */
function NotHereYet() {
  return (
    <div className="bbs-message">
      <p>THIS PART OF THE BOARD IS STILL BEING WIRED.</p>
      <p>
        <Cmd k="H" label="Main menu" href={hrefOf({ name: "main" })} />
      </p>
    </div>
  );
}

const titleOfRouteName = (route: Route) => route.name.replace(/-/g, " ").toUpperCase();

// ---- The app ----

export function App() {
  const hash = useHash();
  const route = useMemo(() => parseRoute(hash), [hash]);
  const back = useBack(hash);
  const def = route ? screenFor(route.name) : undefined;

  const room = useRef<HTMLDivElement>(null);
  const monitor = useRef<HTMLDivElement>(null);
  const body = useRef<HTMLDivElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const lineText = useRef<HTMLParagraphElement>(null);
  const size = useMonitorSize(room);

  const [titleOverride, setTitle] = useState<string | null>(null);
  const [lineOverride, setAgentLine] = useState<string | null>(null);
  const [readingCount, setReadingCount] = useState(0);
  const [commandsOn, setCommandsOn] = useState(true);
  const [crt, setCrt] = useState(true);
  const [dialedAt, setDialedAt] = useState(() => Date.now());
  const [goodbye, setGoodbye] = useState(false);
  const [copied, setCopied] = useState(false);
  const callerNumber = useCallerNumber();

  const reading = useCallback((delta: 1 | -1) => setReadingCount((count) => Math.max(0, count + delta)), []);

  // The dial, login and splash, or the short CONNECT line (§6.1), over the
  // screen, which is mounted under it so its reads run meanwhile.
  const goodbyeNow = useRef<() => void>(() => {});
  const intro = useIntro({ reading: readingCount > 0, onGoodbye: () => goodbyeNow.current() });
  const { finish: finishIntro, redial: redialIntro } = intro;
  // Goodbye (§6.6): the picture collapses as a CRT switched off, then the
  // goodbye screen; a key or click finishes it at once. A second (G) while
  // it collapses, or on the goodbye screen, does nothing.
  const switching = useRef(false);
  goodbyeNow.current = () => {
    if (switching.current || goodbye) return;
    switching.current = true;
    sound.play("goodbye");
    void switchOff(monitor.current).done.then(() => {
      switching.current = false;
      finishIntro();
      setGoodbye(true);
    });
  };
  useLayoutEffect(() => {
    if (goodbye) restore(monitor.current);
  }, [goodbye]);
  const redial = useCallback(() => setDialedAt(Date.now()), []);
  const shell = useMemo<Shell>(
    () => ({ setTitle, setAgentLine, reading, commandsOn, setCommandsOn, crt, setCrt, columns: size.columns, dialedAt, redial }),
    [reading, commandsOn, crt, size.columns, dialedAt, redial],
  );

  // Leaving the goodbye screen by any address.
  useEffect(() => setGoodbye(false), [hash]);

  useEffect(() => {
    if (!intro.covering) paintScreen(monitor.current);
  }, [hash, goodbye, intro.covering]);
  useEffect(() => watchScreen(body.current, () => sound.play("ticker")), []);

  // Opening a screen moves focus to its heading, so a screen reader says it
  // (§7); the first screen leaves the focus on the page, as a load does.
  const opened = useRef(false);
  useEffect(() => {
    if (!opened.current) {
      opened.current = true;
      return;
    }
    heading.current?.focus();
  }, [hash, goodbye]);

  const line = lineOverride ?? agentLines.home();
  const copiedTimer = useRef<number | undefined>(undefined);
  const copy = useCallback(async () => {
    if (await copyToTheClipboard(line)) {
      setCopied(true);
      window.clearTimeout(copiedTimer.current);
      copiedTimer.current = window.setTimeout(() => setCopied(false), COPIED_MS);
      return;
    }
    // The browser refused: select the line, so the visitor copies it.
    const text = lineText.current;
    const selection = window.getSelection();
    if (text && selection) selection.selectAllChildren(text);
  }, [line]);

  // The one key handler (§7), reading the latest state through a ref.
  const keyState = useRef({ commandsOn, kind: def?.kind ?? "list", back, copy });
  keyState.current = { commandsOn, kind: def?.kind ?? "list", back, copy };
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const state = keyState.current;
      const action = decideKey({
        key: event.key,
        repeat: event.repeat,
        ctrlKey: event.ctrlKey,
        metaKey: event.metaKey,
        altKey: event.altKey,
        zone: zoneOf(document.activeElement),
        commandsOn: state.commandsOn,
        screenKind: state.kind,
      });
      const within = monitor.current;
      switch (action.kind) {
        case "none":
          return;
        case "back":
          state.back();
          break;
        case "go":
          window.location.hash = hrefOf(action.to === "search" ? { name: "search", q: "" } : { name: action.to });
          break;
        case "copy":
          void state.copy();
          break;
        case "move": {
          const links = screenLinks(body.current);
          if (links.length === 0) return;
          const at = links.indexOf(document.activeElement as HTMLElement);
          const next = at < 0 ? (action.step > 0 ? 0 : links.length - 1) : Math.min(links.length - 1, Math.max(0, at + action.step));
          links[next]!.focus();
          break;
        }
        case "item": {
          const item = body.current?.querySelector<HTMLElement>(`[data-bbs-item="${action.n}"]`);
          if (!item) return;
          item.click();
          break;
        }
        case "command": {
          const target =
            body.current?.querySelector<HTMLElement>(`[data-bbs-key="${action.key}"]`) ??
            within?.querySelector<HTMLElement>(`[data-bbs-key="${action.key}"]`) ??
            room.current?.querySelector<HTMLElement>(`[data-bbs-key="${action.key}"]`);
          if (!target) return;
          target.click();
          break;
        }
      }
      if (action.kind !== "move" && event.key !== "ArrowLeft") sound.play("key");
      event.preventDefault();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // Hovering moves the highlight, which is the focus (§7).
  const hover = useCallback((event: ReactMouseEvent<HTMLDivElement>) => {
    const target = (event.target as Element).closest<HTMLElement>("a[href], button");
    if (target && document.activeElement !== target) target.focus({ preventScroll: true });
  }, []);

  const monitorStyle = useMemo(() => {
    const style: Record<string, string> = {
      "--dot-w": `${size.dotWidth}px`,
      "--dot-h": `${size.dotHeight}px`,
      "--cols": String(size.columns),
    };
    colors.forEach((colour, index) => {
      style[`--c${index}`] = colour;
    });
    return style as CSSProperties;
  }, [size]);

  let title: string;
  let screen: ReactNode;
  if (goodbye) {
    title = "GOODBYE";
    screen = (
      <Goodbye
        onRedial={() => {
          setGoodbye(false);
          redial();
          redialIntro();
          window.location.hash = hrefOf({ name: "main" });
        }}
      />
    );
  } else if (!route) {
    title = "BAD COMMAND";
    screen = <BadCommand />;
  } else if (!def) {
    title = titleOfRouteName(route);
    screen = <NotHereYet />;
  } else {
    title = titleOverride ?? def.title(route);
    screen = <def.Screen key={`${intro.dials}${hash}`} route={route} />;
  }

  return (
    <ShellContext.Provider value={shell}>
      <div className="bbs-room" ref={room}>
        <div
          className={`bbs-monitor cols-${size.columns}${crt ? " crt" : ""}`}
          style={monitorStyle}
          ref={monitor}
          onMouseOver={hover}
        >
          {intro.view}
          <div className="bbs-panel" hidden={intro.covering}>
            {!goodbye && route?.name === "main" ? <PirateMark /> : null}
            <Rule />
            <h1 className="bbs-title" tabIndex={-1} ref={heading}>
              {` HYPERGROUND / ${title} `}
            </h1>
            <Rule />
            <p className="bbs-caller">
              {callerNumber === null ? "GUEST  /  1200 BAUD" : `GUEST  /  CALLER #${callerNumber}  /  1200 BAUD`}
            </p>
          </div>
          <div className="bbs-body" ref={body} hidden={intro.covering}>
            {!goodbye && route ? <SectionBanner route={route.name} /> : null}
            {screen}
          </div>
          <div className="bbs-bottom" hidden={intro.covering}>
            <Rule />
            <section className="bbs-agent" aria-label="Tell your agent">
              <div className="bbs-agent-head">
                <p className="bbs-agent-label" aria-live="polite">
                  {copied ? "COPIED. PASTE IT TO YOUR AGENT." : "TELL YOUR AGENT:"}
                </p>
                <Cmd k="Y" label="COPY" onRun={() => void copy()} />
              </div>
              <p className="bbs-agent-line" ref={lineText} onClick={() => void copy()}>
                {line}
              </p>
            </section>
            <Footer reading={readingCount > 0} dialedAt={dialedAt} onGoodbye={() => goodbyeNow.current()} />
          </div>
        </div>
        <SoundToggle />
      </div>
    </ShellContext.Provider>
  );
}
