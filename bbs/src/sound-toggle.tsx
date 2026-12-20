// THE SPEAKER TOGGLE (design doc 22 §6.8), beside the monitor: `(V)` or a
// click turns sound on or off for this and later visits. While no clip is
// named in `sound-assets.ts` it isn't drawn, so `(V)` does nothing.

import { useSyncExternalStore } from "react";
import { sound } from "./sound.ts";

export function SoundToggle() {
  const on = useSyncExternalStore(sound.onChange, sound.isOn, sound.isOn);
  if (!sound.available) return null;
  return (
    <button
      type="button"
      className="bbs-sound"
      data-bbs-key="v"
      data-bbs-sound=""
      aria-keyshortcuts="V"
      aria-pressed={on}
      onClick={() => sound.toggle()}
    >
      <span aria-hidden="true">(V)</span> Sound {on ? "on" : "off"}
    </button>
  );
}
