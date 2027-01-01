// THE BAND AT THE FOOT OF THE HOME PAGE: the earlier film, for visitors who
// scroll all the way down. It loads nothing until the visitor comes near.

import { ArrowRight } from "lucide-react";
import { bikeFilm } from "../dial-in-assets.ts";
import { HarborFilm } from "./film.tsx";

export function FilmBand() {
  return (
    <section aria-labelledby="film-band-title" className="film-band">
      <div className="film-band-words">
        <h2 id="film-band-title">
          <span>Ask someone</span> who can see the bike
        </h2>
        <p>
          The seller says it&apos;s mint. In this short film, Mia&apos;s agent pays a frame builder nearby to look at
          the bike first, and she finds hidden rust.
        </p>
        <p className="inbox-actions">
          <a href="/paid-inbox/">
            Get paid for what you know
            <ArrowRight aria-hidden="true" />
          </a>
        </p>
      </div>
      <HarborFilm movie={bikeFilm} label="A short film about a vintage bike" covered={false} lazy />
    </section>
  );
}
