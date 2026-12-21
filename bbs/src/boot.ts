// THE PAGE'S STARTUP SEQUENCE (design doc 22 §6.1, §6.8): extracted from
// `main.tsx` without DOM mount or CSS imports so Node tests can drive boot
// against `fakeFetch` and verify observed request ordering directly.

import { api, type Client } from "./api.ts";
import { dialIn, type Dial } from "./intro.ts";
import { parseRoute } from "./routes.ts";
import { sound, startSound, type Sound } from "./sound.ts";

export interface BootEnv {
  hash: string;
  client?: Client;
  player?: Sound;
  target?: Pick<EventTarget, "addEventListener"> | null;
  doc?: Pick<EventTarget, "addEventListener"> | null;
  now?: number;
}

/** Starts the first screen's calls when landing on the main menu, then wires
 *  the sound player so clip prefetches wait for the first API answer. */
export function bootBbs(env: BootEnv): Dial | null {
  const client = env.client ?? api;
  const dial = parseRoute(env.hash)?.name === "main" ? dialIn(env.now, client) : null;
  startSound({
    player: env.player ?? sound,
    client,
    target: env.target ?? null,
    doc: env.doc ?? null,
  });
  return dial;
}
