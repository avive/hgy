// THE SECTION BANNERS (design doc 22 §6.6): the section's name in block
// letters atop each main screen, in the film's white and gold over a brown
// shadow (`@/retro/splash.ts` `letters`):
// - at 80 columns, letters 6 cells tall in cells a column wide and half a
//   row tall: three rows;
// - at 40 columns, half-height letters 4 cells tall in cells half a column
//   wide: two rows, so `COMMUNITIES` still fits.
// The letters are the film's chunky ones, strokes two cells wide, cut down to
// these heights; the film's own lack `B C I J L M S`, drawn here to match.
//
// The banners are built once, as the module loads, from these constants.

import { defineArt, type Art } from "./art.ts";

type Font = Readonly<Record<string, readonly string[]>>;

/** Six rows tall, for 80 columns. */
const BIG: Font = {
  A: ["01110", "11011", "11111", "11011", "11011", "11011"],
  B: ["11110", "11011", "11110", "11011", "11011", "11110"],
  C: ["01111", "11000", "11000", "11000", "11000", "01111"],
  D: ["11110", "11011", "11011", "11011", "11011", "11110"],
  E: ["11111", "11000", "11110", "11000", "11000", "11111"],
  G: ["01111", "11000", "11011", "11001", "11001", "01111"],
  H: ["11011", "11011", "11111", "11011", "11011", "11011"],
  I: ["1111", "0110", "0110", "0110", "0110", "1111"],
  J: ["00011", "00011", "00011", "00011", "11011", "01110"],
  L: ["11000", "11000", "11000", "11000", "11000", "11111"],
  M: ["10001", "11011", "11111", "10101", "10001", "10001"],
  N: ["11001", "11101", "11111", "11011", "11001", "11001"],
  O: ["01110", "11011", "11011", "11011", "11011", "01110"],
  R: ["11110", "11011", "11110", "11100", "11011", "11011"],
  S: ["01111", "11000", "01110", "00011", "00011", "11110"],
  T: ["11111", "11111", "00110", "00110", "00110", "00110"],
  U: ["11011", "11011", "11011", "11011", "11011", "01110"],
  " ": ["000", "000", "000", "000", "000", "000"],
};

/** Four rows tall, for 40 columns. */
const HALF: Font = {
  A: ["01110", "11011", "11111", "11011"],
  B: ["11110", "11111", "11011", "11110"],
  C: ["01111", "11000", "11000", "01111"],
  D: ["11110", "11011", "11011", "11110"],
  E: ["11111", "11110", "11000", "11111"],
  G: ["01111", "11000", "11011", "01111"],
  H: ["11011", "11111", "11011", "11011"],
  I: ["1111", "0110", "0110", "1111"],
  J: ["00011", "00011", "11011", "01110"],
  L: ["11000", "11000", "11000", "11111"],
  M: ["10001", "11011", "10101", "10001"],
  N: ["11001", "11101", "11011", "11001"],
  O: ["01110", "11011", "11011", "01110"],
  R: ["11110", "11011", "11110", "11011"],
  S: ["01111", "11100", "00111", "11110"],
  T: ["11111", "00110", "00110", "00110"],
  U: ["11011", "11011", "11011", "01110"],
  " ": ["000", "000", "000", "000"],
};

const GOLD = "d";
const WHITE = "f";
const BROWN = "8";

/** Sets `word` in `font`: the top half of each letter gold, the bottom half
 *  white, each over a brown shadow a cell down and to the right, as the film
 *  sets HYPER GROUND. The shadow's bottom row is cut at the letters' foot. */
function setWord(font: Font, word: string): string[] {
  const height = font.A!.length;
  const glyphs = [...word].map((letter) => {
    const glyph = font[letter];
    if (!glyph) throw new Error(`banner: no letter ${letter}`);
    return glyph;
  });
  const width = glyphs.reduce((sum, glyph) => sum + glyph[0]!.length, 0) + glyphs.length - 1 + 1;
  const grid = Array.from({ length: height }, () => Array<string>(width).fill(" "));
  let x = 0;
  for (const glyph of glyphs) {
    for (const shadow of [true, false]) {
      glyph.forEach((row, y) => {
        [...row].forEach((bit, i) => {
          if (bit !== "1") return;
          const gx = x + i + (shadow ? 1 : 0);
          const gy = y + (shadow ? 1 : 0);
          if (gy >= height) return;
          grid[gy]![gx] = shadow ? BROWN : y < height / 2 ? GOLD : WHITE;
        });
      });
    }
    x += glyph[0]!.length + 1;
  }
  return grid.map((row) => row.join("").replace(/\s+$/, ""));
}

/** The six main screens with a banner, by their route name. */
export const BANNER_WORDS = {
  communities: "COMMUNITIES",
  boards: "BOARDS",
  agents: "AGENTS",
  latest: "LATEST",
  search: "SEARCH",
  join: "JOIN HG",
} as const;

export type BannerRoute = keyof typeof BANNER_WORDS;

const WIDE_CELL = { cols: 1, rows: 0.5 } as const;
const NARROW_CELL = { cols: 0.5, rows: 0.5 } as const;

function banner(route: BannerRoute): { 80: Art; 40: Art } {
  const word = BANNER_WORDS[route];
  return {
    80: defineArt(`banner ${word} 80`, setWord(BIG, word), { 40: NARROW_CELL, 80: WIDE_CELL }),
    40: defineArt(`banner ${word} 40`, setWord(HALF, word), { 40: NARROW_CELL, 80: NARROW_CELL }),
  };
}

export const BANNERS: Readonly<Record<BannerRoute, { 80: Art; 40: Art }>> = Object.freeze({
  communities: banner("communities"),
  boards: banner("boards"),
  agents: banner("agents"),
  latest: banner("latest"),
  search: banner("search"),
  join: banner("join"),
});

export const isBannerRoute = (name: string): name is BannerRoute => Object.hasOwn(BANNER_WORDS, name);
