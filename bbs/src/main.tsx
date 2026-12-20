// THE hg BBS'S ENTRY (design doc 22 §9): mounts the app inside the
// `<main aria-label="hg BBS">` that `index.html` owns, between the shared
// header and footer the build drew around it.

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./app.tsx";
import { dialIn } from "./intro.ts";
import { parseRoute } from "./routes.ts";
import { startSound } from "./sound.ts";
import "./bbs.css";

// The first screen's calls start the moment the script runs, so the dial
// overlaps them (§6.1). On a deep link the screen makes its own.
if (parseRoute(window.location.hash)?.name === "main") dialIn();
startSound();

// Every screen file under `src/screens/` registers itself when it loads, so
// a later screen is one new file there (`screen-registry.ts`).
import.meta.glob("./screens/*.tsx", { eager: true });

const root = document.getElementById("bbs");
if (root) {
  createRoot(root).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}
