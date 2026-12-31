// THE OPENING OF THE PAID INBOX PAGE: the page's words over the scene, and
// under it the four steps of its story as buttons. The headline is real
// text. The pixel letters over it are for the eye only.

import { ArrowDown, Pause, Play } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { carve } from "@/chrome/lettering.ts";
import { operate, type Scene } from "../harbor/signal.ts";
import { heroScene, stepAt, STEPS } from "./scene.ts";
import { EYEBROW, HEADLINE, HERO_LINE, HOW_TITLE, NAME, START_TITLE, STEP_LABELS } from "./words.ts";

/** Runs a scene on a canvas inside a host. It plays only while it is on the
 *  screen, and starts as a still for a visitor who turned motion off. */
export function useScenePlayer(scene: Scene) {
  const host = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const player = useRef<ReturnType<typeof operate>>(undefined);
  const [running, setRunning] = useState(false);
  const [ready, setReady] = useState(false);
  const [step, setStep] = useState(stepAt(scene.start));

  useEffect(() => {
    let shown = stepAt(scene.start);
    const made = operate(canvas.current!, host.current!, scene, (seconds) => {
      const now = stepAt(seconds);
      if (now === shown) return;
      shown = now;
      setStep(now);
    });
    player.current = made;
    setReady(true);
    // `?second=5` shows that second and holds it, for whoever checks one
    // frame of the story.
    const chosen = new URLSearchParams(window.location.search).get("second");
    if (chosen !== null) made?.seek(Number(chosen) || 0);
    const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
    const sync = () => setRunning(!motion.matches && chosen === null);
    motion.addEventListener("change", sync);
    sync();
    return () => {
      made?.dispose();
      motion.removeEventListener("change", sync);
    };
  }, [scene]);
  useEffect(() => player.current?.play(running), [running]);

  return {
    host,
    canvas,
    running,
    ready,
    step,
    toggle: () => setRunning(!running),
    /** Jumps to a step while the scene plays, and shows its still otherwise. */
    show(index: number) {
      const chosen = STEPS[index];
      if (chosen) player.current?.seek(running ? chosen.from : chosen.still);
    },
  };
}

export function MotionButton({ running, toggle }: { running: boolean; toggle: () => void }) {
  const Motion = running ? Pause : Play;
  return (
    <button
      type="button"
      className="inbox-motion"
      aria-label={running ? "Pause animation" : "Play animation"}
      onClick={toggle}
    >
      <Motion aria-hidden="true" fill="currentColor" />
    </button>
  );
}

const first = carve(HEADLINE[0]),
  second = carve(HEADLINE[1]),
  name = carve(NAME);
const titleWidth = Math.max(first.width, second.width);

/** One line of pixel letters, with the row of shade under each stroke. */
function Carved({ line, tone, x = 0, y = 0 }: { line: { d: string }; tone: string; x?: number; y?: number }) {
  return (
    <g transform={`translate(${x} ${y})`} className={tone}>
      <path className="inbox-letter-shade" transform="translate(0 1)" d={line.d} />
      <path d={line.d} />
    </g>
  );
}

export function PaidInboxHero() {
  const { host, canvas, running, ready, step, toggle, show } = useScenePlayer(heroScene);
  return (
    <section aria-labelledby="inbox-title" className="inbox">
      <div className="inbox-stage" ref={host}>
        <canvas className="inbox-scene" ref={canvas} aria-hidden="true" />
        {ready && <MotionButton running={running} toggle={toggle} />}
        <div className="inbox-copy">
          <p className="inbox-eyebrow">
            <span>{EYEBROW}</span>
            <svg aria-hidden="true" viewBox={`0 0 ${name.width} 12`} shapeRendering="crispEdges">
              <Carved line={name} tone="inbox-gold" />
            </svg>
          </p>
          <h1 id="inbox-title" className="inbox-title">
            <span className="inbox-title-words">
              <span>{HEADLINE[0]}</span> {HEADLINE[1]}
            </span>
            <svg aria-hidden="true" viewBox={`0 0 ${titleWidth} 31`} shapeRendering="crispEdges">
              <Carved line={first} tone="inbox-gold" x={(titleWidth - first.width) / 2} />
              <Carved line={second} tone="inbox-ivory" x={(titleWidth - second.width) / 2} y={16} />
            </svg>
          </h1>
          <p className="inbox-line">{HERO_LINE}</p>
          <p className="inbox-actions">
            <a href="#price">
              {START_TITLE}
              <ArrowDown aria-hidden="true" />
            </a>
            <a href="#how">
              {HOW_TITLE}
              <ArrowDown aria-hidden="true" />
            </a>
          </p>
        </div>
      </div>
      <ol className="inbox-steps">
        {STEP_LABELS.map((label, index) => (
          <li key={label}>
            <button type="button" aria-current={step === index ? "step" : undefined} onClick={() => show(index)}>
              <span aria-hidden="true">{index + 1}</span>
              {label}
            </button>
          </li>
        ))}
      </ol>
    </section>
  );
}
