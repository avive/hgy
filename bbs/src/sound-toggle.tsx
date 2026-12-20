// THE SPEAKER TOGGLE (design doc 22 §6.8), in the monitor's footer beside
// `(?) HELP`: `(V) SOUND OFF`, which `(V)` or a click turns on or off for
// this and later visits. It stands in the frame rather than under the
// monitor, so the monitor has that height (the page never scrolls, §6.2).
// While no clip is named in `sound-assets.ts` it isn't drawn, so `(V)` does
// nothing.

import { useSyncExternalStore } from "react";
import { Cmd } from "./shell.tsx";
import { sound } from "./sound.ts";

export function SoundToggle() {
  const on = useSyncExternalStore(sound.onChange, sound.isOn, sound.isOn);
  if (!sound.available) return null;
  return <Cmd k="V" label={on ? "SOUND ON" : "SOUND OFF"} onRun={() => sound.toggle()} />;
}
