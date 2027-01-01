// THE FILM at the top of "How it works": one question from a stranger to the
// answer, in two minutes. Nothing of it loads before the visitor presses play.
// Until then its poster stands there, a picture that the browser fetches when
// the visitor comes near. The film's words are in its picture, so it has no
// subtitles of its own.

import { Play } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";
import { walkthrough } from "../dial-in-assets.ts";
import { FILM_BUTTON, FILM_LINE } from "./words.ts";

/** Up to this width the tall cut plays. `walkthrough.css` has the same width. */
const PHONE = "(max-width: 45rem)";

export function Walkthrough() {
  const player = useRef<HTMLVideoElement>(null);
  const story = useId();
  // Without scripts the browser's own controls are there from the start.
  const [waiting, setWaiting] = useState(false);
  const [failed, setFailed] = useState(false);
  useEffect(() => setWaiting(true), []);

  function start() {
    setWaiting(false);
    const film = player.current!;
    film.focus();
    // A play request that the browser refuses leaves its own controls, so the visitor can press play there.
    void film.play().catch(() => {});
  }
  const { wide, tall } = walkthrough;
  return (
    <figure className="paid-film">
      <div className="paid-film-screen">
        <picture>
          <source media={PHONE} srcSet={tall.poster} width={tall.width} height={tall.height} />
          <img src={wide.poster} width={wide.width} height={wide.height} loading="lazy" decoding="async" alt="" />
        </picture>
        <video
          ref={player}
          controls={!waiting}
          playsInline
          preload="none"
          tabIndex={-1}
          aria-label={walkthrough.name}
          aria-describedby={story}
        >
          <source media={PHONE} src={tall.mp4} type="video/mp4" />
          <source src={wide.mp4} type="video/mp4" onError={() => setFailed(true)} />
        </video>
        {waiting && !failed && (
          <button type="button" className="paid-film-play" onClick={start}>
            <span>
              <Play aria-hidden="true" fill="currentColor" />
              {FILM_BUTTON}
            </span>
          </button>
        )}
      </div>
      <figcaption>
        {FILM_LINE}
        {failed && (
          <>
            {" "}
            <a href={wide.mp4}>Open film</a>
          </>
        )}
        <span className="sr-only" id={story}>
          {walkthrough.story}
        </span>
      </figcaption>
    </figure>
  );
}
