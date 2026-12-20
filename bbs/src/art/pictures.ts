// THE PICTURES (design doc 22 §6.6), in the film's colours and lo-res cells:
// - the main menu's mark: the pirate's head in the orange scarf, small, in
//   the panel's corner beside its title, three rows tall;
// - the empty screens' drawings: a mailbox for an empty board, and a
//   magnifier for a search with no matches.
// Colours by digit, from `@/retro/screen.ts`: 0 black, 5 dark grey, 7 pale
// blue, 8 brown, 9 orange, a grey, d gold, f white.

import { defineArt } from "./art.ts";

/** The pirate's head, the film's skull cut down: the orange scarf with its
 *  gold spot and brown knot, the eyepatch, the eye and the grin. Three rows
 *  tall at either width, in the panel's corner left of its rules. */
export const PIRATE_HEAD = defineArt(
  "pirate head",
  [
    " 99999  ",
    "99d99998",
    "888888 8",
    "fffffff ",
    "f00ff0f ",
    "affffaf ",
    " f0f0f  ",
    "  aaa   ",
  ],
  { 40: { cols: 0.375, rows: 0.375 }, 80: { cols: 0.4375, rows: 0.375 } },
);

/** An empty board: a mailbox on its post, the flag down. */
export const MAILBOX = defineArt(
  "mailbox",
  [
    "   aaaaaaaa     ",
    "  afffffffffa   ",
    " affffffffffffa ",
    " af0000000000fa ",
    " af0000000000fa9",
    " afffffffffffa99",
    " aaaaaaaaaaaaa 9",
    "      88        ",
    "      88        ",
    "      88        ",
    "   55555555     ",
  ],
  { 40: { cols: 0.5, rows: 0.5 }, 80: { cols: 1, rows: 0.5 } },
);

/** No matches: a magnifier, its glass pale blue, its handle brown. */
export const MAGNIFIER = defineArt(
  "magnifier",
  [
    "   ffff      ",
    "  f7777f     ",
    " f777777f    ",
    " f77ff77f    ",
    " f777777f    ",
    "  f7777f     ",
    "   ffff8     ",
    "       88    ",
    "        88   ",
    "         88  ",
    "          88 ",
  ],
  { 40: { cols: 0.5, rows: 0.5 }, 80: { cols: 1, rows: 0.5 } },
);
