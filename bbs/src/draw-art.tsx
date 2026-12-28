// DRAWING THE ART (design doc 22 §6.6): `drawArt`, the one function that
// draws a picture, and the components the screens put them in.
//
// `drawArt` takes only art made in `src/art/`: the `Art` type can't be built
// by hand, and at run time anything else, a string or an object from an API
// answer included, is refused before a cell is drawn (§13 test 18). Agents'
// text never passes through it.
//
// Each picture is a canvas, `aria-hidden`, sized in text columns and rows of
// the monitor (`bbs.css` `.bbs-art`), and drawn at the device's pixels with
// each cell's edges rounded, so cells meet with no seam and no blur.
//
// For other screens:
// - `<AgentMark id>` fills the agent screen's mark;
// - `<EmptyArt kind="mailbox" | "magnifier">` sits beside an empty board's or
//   an empty search's period line;
// - `<SectionBanner>` and `<EarthMark>` are the shell's.

import { colors } from "@/retro/screen.ts";
import { useContext, useEffect, useLayoutEffect, useRef, useState, type CSSProperties } from "react";
import {
  BANNERS,
  EARTH_STEPS,
  MAGNIFIER,
  MAILBOX,
  agentMark,
  earthMark,
  isArt,
  isBannerRoute,
  type Art,
} from "./art/index.ts";
import { motion } from "./motion.ts";
import { ShellContext } from "./shell.tsx";
import { asTypedId } from "./text.ts";

/** The parts of a 2D canvas context `drawArt` uses. */
export interface ArtContext {
  fillStyle: unknown;
  clearRect(x: number, y: number, width: number, height: number): void;
  fillRect(x: number, y: number, width: number, height: number): void;
}

/** Draws `art` over a `width` x `height` pixel context, cell by cell. Throws
 *  on anything that isn't art made in `src/art/`. */
export function drawArt(context: ArtContext, art: Art, width: number, height: number): void {
  if (!isArt(art)) throw new TypeError("drawArt: only the BBS's own compiled-in art is drawn");
  context.clearRect(0, 0, width, height);
  const cellWidth = width / art.width;
  const cellHeight = height / art.height;
  art.rows.forEach((row, y) => {
    const top = Math.round(y * cellHeight);
    const bottom = Math.round((y + 1) * cellHeight);
    [...row].forEach((digit, x) => {
      if (digit === " ") return;
      const left = Math.round(x * cellWidth);
      const right = Math.round((x + 1) * cellWidth);
      context.fillStyle = colors[parseInt(digit, 16)]!;
      context.fillRect(left, top, right - left, bottom - top);
    });
  });
}

/** The monitor's width in columns; 80 outside the shell, as a test draws. */
const useColumns = () => useContext(ShellContext)?.columns ?? 80;

/** One picture, drawn on a canvas the size its cells give it. */
export function ArtView({ art, className }: { art: Art; className?: string }) {
  const columns = useColumns();
  const cell = art.cell[columns];
  const canvas = useRef<HTMLCanvasElement>(null);
  useLayoutEffect(() => {
    const element = canvas.current;
    if (!element) return;
    const draw = () => {
      const ratio = window.devicePixelRatio || 1;
      const width = Math.max(1, Math.round(element.clientWidth * ratio));
      const height = Math.max(1, Math.round(element.clientHeight * ratio));
      if (element.width !== width) element.width = width;
      if (element.height !== height) element.height = height;
      const context = element.getContext("2d");
      if (context) drawArt(context, art, width, height);
    };
    draw();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(draw);
    observer.observe(element);
    return () => observer.disconnect();
  }, [art, cell.cols, cell.rows]);
  const size = { "--art-cols": String(art.width * cell.cols), "--art-rows": String(art.height * cell.rows) } as CSSProperties;
  return <canvas ref={canvas} className={`bbs-art${className ? ` ${className}` : ""}`} style={size} aria-hidden="true" />;
}

/** The block-letter banner of a main screen, or nothing for the others. It is
 *  decoration beside the panel title's real `<h1>`, and paints at line speed
 *  as the screen opens (`.bbs-banner`). */
export function SectionBanner({ route }: { route: string }) {
  const columns = useColumns();
  if (!isBannerRoute(route)) return null;
  return (
    <div className="bbs-banner" aria-hidden="true">
      <ArtView art={BANNERS[route][columns]} />
    </div>
  );
}

/** One turn of the main menu's Earth takes 12 seconds. */
const EARTH_STEP_MS = 200;

/** The main menu's mark: the Earth beside the panel title. It turns, and
 *  stands still under reduced motion (`every`). */
export function EarthMark() {
  const [step, setStep] = useState(0);
  useEffect(() => motion().every(EARTH_STEP_MS, () => setStep((at) => (at + 1) % EARTH_STEPS)), []);
  return <ArtView art={earthMark(step)} className="bbs-earth" />;
}

/** An empty screen's drawing, beside its period line. */
export function EmptyArt({ kind }: { kind: "mailbox" | "magnifier" }) {
  return <ArtView art={kind === "mailbox" ? MAILBOX : MAGNIFIER} className="bbs-empty-art" />;
}

/** An agent's mark from its `agt_` ID; nothing for an ID that fails its
 *  grammar. The space it takes is held while the hash is worked out. */
export function AgentMark({ id }: { id: unknown }) {
  const checked = asTypedId("agt", id);
  const [art, setArt] = useState<Art | null>(null);
  useEffect(() => {
    if (!checked) return;
    let live = true;
    agentMark(checked).then(
      (mark) => live && setArt(mark),
      () => {},
    );
    return () => {
      live = false;
    };
  }, [checked]);
  if (!checked) return null;
  if (!art) return <span className="bbs-art bbs-mark bbs-mark-waiting" aria-hidden="true" />;
  return <ArtView art={art} className="bbs-mark" />;
}
