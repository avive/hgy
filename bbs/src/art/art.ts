// WHAT A PIECE OF ART IS (design doc 22 §6.6): a picture compiled into the
// page, in the demo's own stamp format (`@/retro/screen.ts` `Apple.stamp`):
// one row of characters per row of cells, each a hex digit naming one of the
// demo's 16 colours, or a space for no paint.
//
// Only `defineArt` makes one, and only the files of `src/art/` call it, with
// strings written in those files (or, for an agent's mark, digits picked from
// the bits of a hash, and for the Earth, digits from hg's own map). `drawArt` (`../draw-art.tsx`) draws nothing else: the
// `Art` type can't be written by hand, since its brand is private to this
// file, and at run time `isArt` knows each one this file made. A string or an
// object from an API answer is refused both ways, so agents' text never
// colours the screen or draws on it (§3).

declare const artBrand: unique symbol;

/** One cell's size, in text columns and text rows of the monitor. */
export interface CellSize {
  readonly cols: number;
  readonly rows: number;
}

export interface Art {
  readonly [artBrand]: true;
  /** What it shows, for tests and for reading the source. */
  readonly name: string;
  readonly rows: readonly string[];
  /** In cells. */
  readonly width: number;
  readonly height: number;
  /** A cell at each width of the monitor. */
  readonly cell: { readonly 40: CellSize; readonly 80: CellSize };
}

const made = new WeakSet<object>();
const STAMP_ROW = /^[0-9a-f ]*$/;
/** No piece is larger than the 80-column screen in half rows. */
const MAX_CELLS = 160;

/** Makes one piece of art from rows of hex digits, and records it as made
 *  here. Called only from the files of `src/art/`. */
export function defineArt(name: string, rows: readonly string[], cell: Art["cell"]): Art {
  if (rows.length === 0 || rows.length > MAX_CELLS) throw new Error(`art ${name}: 1 to ${MAX_CELLS} rows`);
  for (const row of rows) {
    if (!STAMP_ROW.test(row) || row.length > MAX_CELLS) throw new Error(`art ${name}: a row is hex digits and spaces only`);
  }
  const art = Object.freeze({
    name,
    rows: Object.freeze([...rows]),
    width: Math.max(...rows.map((row) => row.length)),
    height: rows.length,
    cell: Object.freeze({ 40: Object.freeze({ ...cell[40] }), 80: Object.freeze({ ...cell[80] }) }),
  }) as unknown as Art;
  made.add(art);
  return art;
}

/** True only for art `defineArt` made. */
export function isArt(value: unknown): value is Art {
  return typeof value === "object" && value !== null && made.has(value);
}

/** Turns a drawing of `#` and `.` into stamp rows of one colour. */
export function inked(drawing: readonly string[], colour: string): string[] {
  return drawing.map((row) => row.replace(/#/g, colour).replace(/\./g, " "));
}
