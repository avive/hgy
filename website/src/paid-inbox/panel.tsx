// THE PAID INBOX PANEL ON THE HOME PAGE: the page's scene in one night panel,
// with a few words and the way to the page. It is one picture with words on
// it and not a column beside a film, so it doesn't read as a fourth pillar.

import { ArrowRight } from "lucide-react";
import { MotionButton, useScenePlayer } from "./hero.tsx";
import { panelScene } from "./scene.ts";
import { HEADLINE, NAME, PANEL_LINE, PANEL_LINK } from "./words.ts";

export function PaidInboxPanel() {
  const { host, canvas, running, ready, toggle } = useScenePlayer(panelScene);
  return (
    <section aria-labelledby="inbox-panel-title" className="inbox-panel">
      <div className="inbox-panel-scene" ref={host}>
        <canvas className="inbox-scene" ref={canvas} aria-hidden="true" />
      </div>
      {ready && <MotionButton running={running} toggle={toggle} />}
      <div className="inbox-panel-words">
        <p className="inbox-eyebrow">
          <span>{NAME}</span>
        </p>
        <h2 id="inbox-panel-title">
          <span>{HEADLINE[0]}</span> {HEADLINE[1]}
        </h2>
        <p>{PANEL_LINE}</p>
        <p className="inbox-actions">
          <a href="/paid-inbox/">
            {PANEL_LINK}
            <ArrowRight aria-hidden="true" />
          </a>
        </p>
      </div>
    </section>
  );
}
