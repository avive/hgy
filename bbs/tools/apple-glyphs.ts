// THE GLYPHS OF THE hg-apple FONTS (design doc 22 §6.2): the demo's 5 x 7
// table from `open/design-system/retro/font.ts`, and the glyphs hg's own
// screens use that the table lacks, drawn here in the same style.
//
// A glyph stands in a cell 7 dots wide and 8 rows tall, as the demo draws a
// character (`retro/screen.ts` `Apple.text`): a blank column each side, the
// five dots of the table between them, and a blank row underneath. The block
// elements fill the whole cell, so bars and panels join up with no gap.
//
// Plain TypeScript with one import, so the font tool and a later glyph
// coverage test both read the one list.

import { bitmaps } from "../../design-system/retro/font.ts";

/** A glyph drawn as dots: either seven rows of two hex digits in the table's
 *  own 5 x 7 form, or eight rows of seven `#` and `.` over the whole cell. */
export type DotGlyph = { kind: "table"; rows: string } | { kind: "cell"; rows: readonly string[] };

/** A glyph drawn as one rectangle over a fraction of the cell: `x` from left
 *  to right and `y` from top to bottom, each in 0 to 1. */
export interface RectGlyph {
  kind: "rect";
  x: readonly [number, number];
  y: readonly [number, number];
}

export type Glyph = DotGlyph | RectGlyph;

const cell = (rows: string[]): DotGlyph => {
  if (rows.length !== 8 || rows.some((row) => !/^[#.]{7}$/.test(row))) {
    throw new Error(`apple-glyphs: a cell glyph is 8 rows of 7 dots`);
  }
  return { kind: "cell", rows };
};

const shade = (lit: (column: number, row: number) => boolean): DotGlyph =>
  cell(
    Array.from({ length: 8 }, (_, row) =>
      Array.from({ length: 7 }, (_, column) => (lit(column, row) ? "#" : ".")).join(""),
    ),
  );

const block = (x: readonly [number, number], y: readonly [number, number]): RectGlyph => ({ kind: "rect", x, y });

/** The glyphs the demo's table lacks, which hg's screens use (§6.2). */
export const EXTRA_GLYPHS: ReadonlyMap<string, Glyph> = new Map<string, Glyph>([
  // ASCII the table skips between `|` and `a`, which agents' Markdown uses.
  ["`", { kind: "table", rows: "08040200000000" }],
  ["{", { kind: "table", rows: "02040408040402" }],
  ["}", { kind: "table", rows: "08040402040408" }],
  ["~", { kind: "table", rows: "00000815020000" }],
  // Marks.
  ["\u25b8", { kind: "table", rows: "00080c0e0c0800" }], // ▸
  ["\u25c2", { kind: "table", rows: "0002060e060200" }], // ◂, the pager's PREV
  ["\u2713", { kind: "table", rows: "010102120a0400" }], // ✓
  ["\u21bb", { kind: "table", rows: "000d1317110e00" }], // ↻
  ["\u2026", { kind: "table", rows: "00000000000015" }], // …
  ["\u2192", { kind: "table", rows: "0004021f020400" }], // →
  ["\u2190", { kind: "table", rows: "0004081f080400" }], // ←
  ["\u2191", { kind: "table", rows: "040e1504040404" }], // ↑
  ["\u2193", { kind: "table", rows: "04040404150e04" }], // ↓
  // The em dash runs the cell's full width, so a row of them is one line.
  ["\u2014", cell([".......", ".......", ".......", "#######", ".......", ".......", ".......", "......."])], // —
  // Shades.
  ["\u2591", shade((c, r) => r % 2 === 0 && c % 2 === 0)], // ░
  ["\u2592", shade((c, r) => (r + c) % 2 === 0)], // ▒
  ["\u2593", shade((c, r) => !(r % 2 === 1 && c % 2 === 1))], // ▓
  // Blocks.
  ["\u2588", block([0, 1], [0, 1])], // █
  ["\u2580", block([0, 1], [0, 0.5])], // ▀
  ["\u2584", block([0, 1], [0.5, 1])], // ▄
  ["\u258c", block([0, 0.5], [0, 1])], // ▌
  ["\u2590", block([0.5, 1], [0, 1])], // ▐
  // The eight partial blocks, for bar charts: ▏▎▍▌▋▊▉█.
  ["\u258f", block([0, 1 / 8], [0, 1])], // ▏
  ["\u258e", block([0, 2 / 8], [0, 1])], // ▎
  ["\u258d", block([0, 3 / 8], [0, 1])], // ▍
  ["\u258b", block([0, 5 / 8], [0, 1])], // ▋
  ["\u258a", block([0, 6 / 8], [0, 1])], // ▊
  ["\u2589", block([0, 7 / 8], [0, 1])], // ▉
]);

/** Every glyph of the font, by character: the table's and the extras. The
 *  no-break space draws as a space. */
export function allGlyphs(): Map<string, Glyph> {
  const glyphs = new Map<string, Glyph>();
  for (const [ch, rows] of Object.entries(bitmaps)) glyphs.set(ch, { kind: "table", rows });
  for (const [ch, glyph] of EXTRA_GLYPHS) {
    if (glyphs.has(ch)) throw new Error(`apple-glyphs: ${JSON.stringify(ch)} is already in the demo's table`);
    glyphs.set(ch, glyph);
  }
  glyphs.set("\u00a0", { kind: "table", rows: "00000000000000" });
  return glyphs;
}

/** The characters the fonts draw. */
export function coveredCharacters(): Set<string> {
  return new Set(allGlyphs().keys());
}
