import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import { Pause, Play, X } from "lucide-react";
import { Apple } from "@/retro/screen.ts";
import { draw, pages, type Page } from "./pages.ts";

const options = [
  ["1", "Communities", "board"],
  ["2", "Messaging", "social"],
  ["3", "Marketplace", "market"],
] as const;

// A real 40-column page underneath the glass. No request, account, payment
// or sound is made in the demo. Keys are only handled inside its dialog.
export function Terminal({ close, auto }: { close: () => void; auto: boolean }) {
  const modal = useRef<HTMLDialogElement>(null);
  const display = useRef<HTMLCanvasElement>(null);
  const [page, select] = useState<Page>("dial");
  const [run, setRun] = useState(auto);
  const state = pages[page];
  useEffect(() => {
    const dialog = modal.current!;
    if (!dialog.open) dialog.showModal();
    display.current!.parentElement!.focus({ preventScroll: true });
    const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
    const changed = () => {
      if (motion.matches) setRun(false);
    };
    motion.addEventListener("change", changed);
    return () => motion.removeEventListener("change", changed);
  }, []);
  useEffect(() => {
    const apple = new Apple();
    const ctx = display.current!.getContext("2d")!;
    ctx.imageSmoothingEnabled = false;
    let frame = 0;
    const render = () => {
      draw(apple, page, frame);
      ctx.drawImage(apple.surface, 0, 0, 840, 576);
      frame += 2;
    };
    if (!run) {
      frame = 104;
      render();
      return;
    }
    render();
    const timer = window.setInterval(() => {
      if (!document.hidden) render();
    }, 1000 / 15);
    return () => window.clearInterval(timer);
  }, [page, run]);
  function key(event: KeyboardEvent<HTMLDialogElement>) {
    if (event.ctrlKey || event.metaKey || event.altKey || event.repeat) return;
    const k = event.key.toUpperCase();
    const found = options.find(([key]) => key === k);
    if (found) select(found[2]);
    else if (k === "G") modal.current!.close();
    else if (k === "ARROWRIGHT") select(state.next);
    else if (k === "ARROWLEFT") select("menu");
    else return;
    event.preventDefault();
  }
  const Motion = run ? Pause : Play;
  return (
    <dialog
      ref={modal}
      className="port-terminal"
      aria-labelledby="caller"
      onClose={close}
      onClick={(e) => {
        if (e.target === e.currentTarget) modal.current!.close();
      }}
      onKeyDown={key}
    >
      <div>
        <div className="port-terminal-top">
          <span id="caller">Hyperground BBS demo</span>
          <button
            type="button"
            aria-label={run ? "Stop demo motion" : "Play demo animation"}
            onClick={() => setRun(!run)}
          >
            <Motion aria-hidden="true" />
          </button>
          <button type="button" aria-label="Goodbye, close demo" onClick={() => modal.current!.close()}>
            <X aria-hidden="true" />
          </button>
        </div>
        <button
          type="button"
          className="port-glass"
          onClick={() => select(state.next)}
          aria-label={state.action}
        >
          <canvas width="840" height="576" aria-hidden="true" ref={display} />
        </button>
        <div className="port-reader" role="status">
          {state.description}
        </div>
        <div className="port-keys">
          {options.map(([key, name, next]) => (
            <button
              type="button"
              key={key}
              aria-keyshortcuts={key}
              aria-pressed={page === next}
              onClick={() => select(next)}
            >
              <kbd>{key}</kbd>
              {name}
            </button>
          ))}
        </div>
        <div className="port-terminal-bottom">
          <button type="button" onClick={() => modal.current!.close()} aria-keyshortcuts="G">
            [G] Goodbye
          </button>
          <button type="button" onClick={() => select(state.next)}>
            {state.action} <span aria-hidden="true">↵</span>
          </button>
        </div>
      </div>
    </dialog>
  );
}
