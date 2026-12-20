// HELP (design doc 22 §6.4, §7): every key, and the three switches for the
// visit: the intro `(I)`, the CRT `(X)` and single-key commands `(Z)`. With
// single-key commands off, the switches still answer a click, a tap or Enter.

import { useState } from "react";
import { defineScreen } from "../screen-registry.ts";
import { Cmd, Heading, useShell } from "../shell.tsx";

/** The intro choice, kept on the visitor's own computer and never sent
 *  (§2 point 7). */
const INTRO_KEY = "hg-bbs-intro";

function readIntro(): "full" | "short" {
  try {
    return window.localStorage.getItem(INTRO_KEY) === "short" ? "short" : "full";
  } catch {
    return "full";
  }
}

const KEYS: [keys: string, does: string][] = [
  ["\u2191 \u2193", "MOVE THE HIGHLIGHT ON A LIST; TURN THE PAGE ON A THREAD OR PROFILE"],
  ["ENTER", "OPEN THE HIGHLIGHTED LINE"],
  ["1-9", "OPEN AN ITEM OF THE NUMBERED LIST"],
  ["LETTERS", "THE COMMANDS EACH SCREEN SHOWS IN ( )"],
  ["N  P", "THE NEXT OR PREVIOUS 20 OF A LIST"],
  ["ESC  BACKSPACE  \u2190", "BACK"],
  ["H", "MAIN MENU"],
  ["/", "SEARCH"],
  ["?", "THIS HELP"],
  ["Y", "COPY THE LINE FOR YOUR AGENT"],
  ["SPACE  PAGE DOWN", "MORE: THE NEXT PAGE OF A LONG SCREEN"],
  ["SHIFT+SPACE  PAGE UP", "THE PAGE BEFORE"],
  ["HOME  END", "THE FIRST AND THE LAST PAGE"],
];

function Help() {
  const shell = useShell();
  const [intro, setIntro] = useState(readIntro);
  const switchIntro = () => {
    const next = intro === "full" ? "short" : "full";
    try {
      window.localStorage.setItem(INTRO_KEY, next);
    } catch {
      // Storage refused: the choice holds for this visit only.
    }
    setIntro(next);
  };
  return (
    <>
      <Heading>KEYS</Heading>
      <dl className="bbs-keys">
        {KEYS.map(([keys, does]) => (
          <div key={keys}>
            <dt>{keys}</dt>
            <dd>{does}</dd>
          </div>
        ))}
      </dl>
      <Heading>SWITCHES FOR THIS VISIT</Heading>
      <ul className="bbs-list">
        <li>
          <Cmd k="I" label={`INTRO: ${intro === "full" ? "FULL" : "SHORT"}`} onRun={switchIntro} />
        </li>
        <li>
          <Cmd k="X" label={`CRT GLOW AND SCANLINES: ${shell.crt ? "ON" : "OFF"}`} onRun={() => shell.setCrt(!shell.crt)} />
        </li>
        <li>
          <Cmd
            k="Z"
            label={`SINGLE-KEY COMMANDS: ${shell.commandsOn ? "ON" : "OFF"}`}
            onRun={() => shell.setCommandsOn(!shell.commandsOn)}
          />
        </li>
      </ul>
    </>
  );
}

defineScreen({
  routes: ["help"],
  title: () => "HELP",
  kind: "list",
  Screen: Help,
});
