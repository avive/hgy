import { Maximize, Pause, Play, Volume2, VolumeX } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { movie } from "../dial-in-assets.ts";

type Player = HTMLVideoElement & { webkitEnterFullscreen?: () => void; webkitDisplayingFullscreen?: boolean };
const hasSound = (film: Player) => !film.muted && film.volume > 0;
const clock = (n: number) => Math.floor(n / 60) + ":" + String(Math.floor(n % 60)).padStart(2, "0");

// An explicit pause wins over visibility changes. Never resume audio
// just because the visitor scrolled back to the harbor.
export function HarborFilm({ covered, children }: { covered: boolean; children: ReactNode }) {
  const player = useRef<Player>(null);
  const [enhanced, setEnhanced] = useState(false);
  const [playing, setPlaying] = useState(false);
  const [audible, setAudible] = useState(false);
  const [time, setTime] = useState(0);
  const [failed, setFailed] = useState(false);
  const [fullscreen, setFullscreen] = useState(false);
  // Only a visibility pause of a muted video can queue an automatic resume.
  // Consume the request before play(), so a later native pause stays paused.
  const resume = useRef(false);
  const seekTarget = useRef<number | null>(null);
  const [canExpand, setCanExpand] = useState(true);
  const [fullscreenHint, setFullscreenHint] = useState("");
  useEffect(() => {
    if (!fullscreenHint) return;
    const timeout = window.setTimeout(() => setFullscreenHint(""), 4000);
    return () => window.clearTimeout(timeout);
  }, [fullscreenHint]);
  const firstListen = useRef(true);
  const sync = useRef<() => void>(() => {});
  const obscured = useRef(covered);
  function start(film: Player) {
    resume.current = false;
    void film.play().catch(() => {
      // A rapid pause can abort a pending play. Keep all custom controls.
      if (film.paused) setPlaying(false);
    });
  }
  useEffect(() => {
    const film = player.current!;
    const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
    let inView = false;
    let nativeFullscreen = !!film.webkitDisplayingFullscreen;
    function update() {
      const full = document.fullscreenElement === film || nativeFullscreen;
      setFullscreen(full);
      if (obscured.current || document.hidden || (!full && !inView)) {
        if (!film.paused) {
          resume.current = film.muted;
          film.pause();
        }
      } else if (resume.current && film.paused && film.muted) start(film);
    }
    function beginFullscreen() {
      nativeFullscreen = true;
      update();
    }
    function endFullscreen() {
      nativeFullscreen = false;
      update();
    }
    const connection = (navigator as Navigator & { connection?: EventTarget & { saveData?: boolean } })
      .connection;
    let lastPosterOnly: boolean | undefined;
    function preference() {
      const posterOnly = motion.matches || connection?.saveData === true;
      if (posterOnly === lastPosterOnly) return;
      lastPosterOnly = posterOnly;
      resume.current = !posterOnly && film.muted;
      if (posterOnly && (!film.paused || film.currentTime > 0 || seekTarget.current !== null)) {
        seekTarget.current = null;
        film.pause();
        film.preload = "none";
        film.load();
        setTime(0);
      }
      update();
    }
    sync.current = update;
    film.muted = true;
    preference();
    setEnhanced(true);
    const observer = new IntersectionObserver(
      (entries) => {
        inView = (entries.at(-1)?.intersectionRatio ?? 0) >= 0.25;
        update();
      },
      { threshold: [0, 0.25] },
    );
    observer.observe(film);
    film.addEventListener("webkitbeginfullscreen", beginFullscreen);
    film.addEventListener("webkitendfullscreen", endFullscreen);
    document.addEventListener("visibilitychange", update);
    document.addEventListener("fullscreenchange", update);
    motion.addEventListener("change", preference);
    connection?.addEventListener?.("change", preference);
    return () => {
      observer.disconnect();
      film.removeEventListener("webkitbeginfullscreen", beginFullscreen);
      film.removeEventListener("webkitendfullscreen", endFullscreen);
      document.removeEventListener("visibilitychange", update);
      document.removeEventListener("fullscreenchange", update);
      motion.removeEventListener("change", preference);
      connection?.removeEventListener?.("change", preference);
    };
  }, []);
  useEffect(() => {
    obscured.current = covered;
    sync.current();
  }, [covered]);

  function toggle() {
    const film = player.current!;
    resume.current = false;
    if (film.paused) start(film);
    else film.pause();
  }
  function seek(seconds: number) {
    const film = player.current!;
    setTime(seconds);
    if (film.readyState >= HTMLMediaElement.HAVE_METADATA) {
      film.currentTime = seconds;
    } else {
      const pending = seekTarget.current !== null;
      seekTarget.current = seconds;
      if (!pending && film.paused) {
        film.preload = "auto";
        film.load();
      }
    }
  }
  function sound() {
    const film = player.current!;
    if (hasSound(film)) {
      film.muted = true;
      return;
    }
    if (firstListen.current && film.muted) {
      seekTarget.current = null;
      film.currentTime = 0;
      firstListen.current = false;
    }
    if (film.volume === 0) film.volume = 1;
    film.muted = false;
    if (film.paused) start(film);
  }
  async function enlarge() {
    const film = player.current!;
    setFullscreenHint("");
    try {
      if (film.requestFullscreen && document.fullscreenEnabled) await film.requestFullscreen();
      else if (film.webkitEnterFullscreen) film.webkitEnterFullscreen();
      else setCanExpand(false);
    } catch {
      // iPhone Safari can reject an early tap while the poster is still
      // visible. Load only metadata and let a fresh gesture retry.
      if (film.readyState < HTMLMediaElement.HAVE_METADATA) {
        if (film.paused && film.networkState !== HTMLMediaElement.NETWORK_LOADING) {
          film.preload = "metadata";
          film.load();
        }
        setFullscreenHint("Press play, then try fullscreen again.");
      } else {
        setFullscreenHint("Fullscreen unavailable. Try again.");
      }
    }
  }
  const Motion = playing ? Pause : Play;
  const Speaker = audible ? Volume2 : VolumeX;
  return (
    <figure className="port-film" aria-label="Hyperground introduction">
      <div className="port-screen">
        <video
          ref={player}
          width={movie.width}
          height={movie.height}
          poster={movie.poster}
          controls={!enhanced || fullscreen}
          muted
          playsInline
          loop
          preload="none"
          aria-label="Dial in to Hyperground"
          aria-describedby="dial-in-story"
          onPlay={(event) => {
            setFullscreenHint("");
            setPlaying(!event.currentTarget.paused);
          }}
          onPause={(event) => setPlaying(!event.currentTarget.paused)}
          onError={() => setFailed(true)}
          onVolumeChange={(event) => {
            const live = hasSound(event.currentTarget);
            if (live) firstListen.current = false;
            setAudible(live);
          }}
          onLoadedMetadata={(event) => {
            if (seekTarget.current === null) return;
            event.currentTarget.currentTime = seekTarget.current;
            seekTarget.current = null;
          }}
          onTimeUpdate={(event) => {
            if (seekTarget.current === null) setTime(event.currentTarget.currentTime);
          }}
        >
          {movie.webm && <source src={movie.webm} type="video/webm" />}
          <source src={movie.mp4} type="video/mp4" onError={() => setFailed(true)} />
        </video>
        {enhanced && !failed && (
          <button
            type="button"
            tabIndex={-1}
            aria-hidden="true"
            className="port-screen-toggle"
            onClick={toggle}
          >
            {!playing && <Play aria-hidden="true" fill="currentColor" />}
          </button>
        )}
      </div>
      <span className={fullscreenHint ? "port-film-hint" : "sr-only"} role="status">
        {fullscreenHint}
      </span>
      <figcaption>
        <span className="sr-only" id="dial-in-story">
          A seller calls a vintage bike mint. Mia’s agent uses Hyperground to ask a local frame builder to
          inspect the bike in person. She finds hidden rust and a bent frame. The agent pays 40 USDC
          for the inspection and declines the bike. A friend offers a spare. An Earth of light turns beside the
          words “Give your agent new superpowers.” The camera enters a network of agents asking for local knowledge, talking
          privately and trading. The film closes on bbs -&gt; hyperground. The soundtrack includes dial tones,
          a modem and music. All dialogue appears on screen. The example is fictional.
        </span>
        {failed ? (
          <a href={movie.mp4}>Open film</a>
        ) : (
          enhanced && (
            <>
              <button type="button" onClick={toggle} aria-label={playing ? "Pause film" : "Play film"}>
                <Motion aria-hidden="true" fill="currentColor" />
              </button>
              <button
                type="button"
                onClick={sound}
                aria-label={audible ? "Mute film" : "Play film with sound"}
                title={audible ? "Mute film" : "Play film with sound"}
              >
                <Speaker aria-hidden="true" />
              </button>
              <input
                aria-label="Film position"
                type="range"
                min={0}
                max={movie.seconds}
                step={0.1}
                value={time}
                aria-valuetext={clock(time) + " of " + clock(movie.seconds)}
                onChange={(event) => seek(event.currentTarget.valueAsNumber)}
              />
              <span className="port-length">{clock(movie.seconds)}</span>
              {canExpand && (
                <button type="button" onClick={enlarge} aria-label="Fullscreen film">
                  <Maximize aria-hidden="true" />
                </button>
              )}
            </>
          )
        )}
        {children}
      </figcaption>
    </figure>
  );
}
