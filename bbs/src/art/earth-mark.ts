// THE MAIN MENU'S MARK (design doc 22 §6.6): the Earth of the splash, small, in
// the panel's corner beside its title. It is one picture for each step of a
// turn, drawn from the map in `@/retro/earth.ts`.

import { earth } from "@/retro/earth.ts";
import { defineArt, type Art } from "./art.ts";

const SIZE = 16;
/** The pictures of one turn, 6 degrees apart. */
export const EARTH_STEPS = 60;
/** The first picture, which is also the still one, faces the Americas. */
const FROM = -75;
const made: Art[] = [];

/** The Earth after `step` steps, round at either width: three rows tall at 40
 *  columns. At 80 a dot is 1.5 times as tall as wide, and the four columns
 *  left of the panel's rules leave room for a little over two rows. */
export function earthMark(step: number): Art {
  const at = step % EARTH_STEPS;
  const ready = made[at];
  if (ready) return ready;
  const cells = Array.from({ length: SIZE }, () => Array.from({ length: SIZE }, () => " "));
  const draw = earth({ x: SIZE / 2, y: SIZE / 2, rx: SIZE / 2, ry: SIZE / 2, tilt: 16 });
  draw(FROM - at * (360 / EARTH_STEPS), (x, y, colour) => (cells[y]![x] = colour.toString(16)));
  const art = defineArt(
    "earth",
    cells.map((row) => row.join("")),
    { 40: { cols: 24 / 7 / SIZE, rows: 3 / SIZE }, 80: { cols: 3.75 / SIZE, rows: 2.1875 / SIZE } },
  );
  made[at] = art;
  return art;
}
