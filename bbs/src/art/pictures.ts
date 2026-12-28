// THE PICTURES (design doc 22 §6.6), in the film's colours and lo-res cells:
// the empty screens' drawings, a mailbox for an empty board and a magnifier
// for a search with no matches. The main menu's mark is `earth-mark.ts`.
// Colours by digit, from `@/retro/screen.ts`: 0 black, 5 dark grey, 7 pale
// blue, 8 brown, 9 orange, a grey, d gold, f white.

import { defineArt } from "./art.ts";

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
