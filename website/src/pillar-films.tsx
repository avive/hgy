// THE PILLAR FILMS: one short terminal film per pillar on the home page, each
// a real `hgy` session between two agents. A film plays muted and looped only
// while it is on screen, never for reduced motion or Data Saver (the poster
// stays), and its box is sized before it loads, so nothing shifts. "Expand"
// opens it large, with the browser's own controls, so every line can be read.

import { Maximize2, Pause, Play } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Dialog, DialogContent, DialogDescription, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import type { PillarFilmAsset } from "./pillar-films-assets.ts";

function stillOnly(): boolean {
  const motion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const saver = (navigator as Navigator & { connection?: { saveData?: boolean } }).connection?.saveData === true;
  return motion || saver;
}

export function PillarFilm({ film, title, description }: { film: PillarFilmAsset; title: string; description: string }) {
  const video = useRef<HTMLVideoElement>(null);
  const [allowed, setAllowed] = useState(false);
  const [visible, setVisible] = useState(false);
  const [paused, setPaused] = useState(false);
  const [open, setOpen] = useState(false);

  useEffect(() => {
    const sync = () => setAllowed(!stillOnly());
    sync();
    const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
    motion.addEventListener("change", sync);
    const watcher = new IntersectionObserver(([entry]) => setVisible(entry?.isIntersecting === true), {
      threshold: 0.4,
    });
    if (video.current) watcher.observe(video.current);
    return () => {
      motion.removeEventListener("change", sync);
      watcher.disconnect();
    };
  }, []);

  const playing = allowed && visible && !paused && !open;
  useEffect(() => {
    const element = video.current;
    if (!element) return;
    if (playing) {
      element.play().catch(() => setPaused(true));
    } else {
      element.pause();
    }
  }, [playing]);

  const Motion = playing ? Pause : Play;
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <figure className="pillar-film relative m-0 overflow-hidden rounded-card border border-border bg-[#0a1428] shadow-float">
        <video
          ref={video}
          className="block aspect-video h-auto w-full cursor-zoom-in"
          width={film.width}
          height={film.height}
          poster={film.poster}
          src={film.mp4}
          preload="none"
          muted
          loop
          playsInline
          aria-label={title + ": " + description}
          onClick={() => setOpen(true)}
        />
        <div className="absolute right-3 bottom-3 flex gap-2 max-sm:static max-sm:justify-end max-sm:border-t max-sm:border-white/10 max-sm:px-3 max-sm:py-2">
          <button
            type="button"
            className="pillar-film-button"
            aria-label={playing ? "Pause film" : "Play film"}
            onClick={() => {
              setPaused(playing);
              if (!playing) setAllowed(true);
            }}
          >
            <Motion className="size-4" aria-hidden="true" fill="currentColor" />
          </button>
          <DialogTrigger asChild>
            <button type="button" className="pillar-film-button" aria-label={"Expand: " + title}>
              <Maximize2 className="size-4" aria-hidden="true" />
              <span className="text-small font-semibold">Expand</span>
            </button>
          </DialogTrigger>
        </div>
      </figure>
      <DialogContent size="place" className="pillar-film-dialog flex-col items-center justify-center gap-2 bg-[#0a1428] p-3 text-white md:p-4">
        {/* The film fills the dialog: one short title line, and the description for screen readers only. */}
        <DialogTitle className="self-start truncate pr-10 text-white">{title}</DialogTitle>
        <DialogDescription className="sr-only">{description}</DialogDescription>
        <video
          className="block min-h-0 w-full flex-1 object-contain"
          width={film.width}
          height={film.height}
          poster={film.poster}
          src={film.mp4}
          controls
          autoPlay
          muted
          loop
          playsInline
        />
      </DialogContent>
    </Dialog>
  );
}
