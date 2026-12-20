// THE hg-apple WEB FONTS (design doc 22 §6.2), made from the demo's 5 x 7
// table and the extra glyphs of `apple-glyphs.ts`:
//
//   npm run fonts        (in open/bbs; writes public/hg-apple.woff and
//                         public/hg-apple-80.woff, both committed)
//
// - `hg-apple.woff`, square dots, for 40 columns;
// - `hg-apple-80.woff`, dots 1.5 times as tall as wide, for 80 columns, as
//   the Apple IIe's 80-column card drew them (§6.2's 2 x 3 dots).
//
// Each lit dot is one square contour in a cell 7 dots wide and 8 rows tall.
// The em is the cell's height, so a line of the font at `line-height: 1` is
// one text row, and the advance is the cell's width: 7/8 em in the square
// cut, 7/12 em in the tall one. The baseline sits under the seventh row, so
// a fallback font's capitals stand on the same line as the table's.
//
// opentype.js draws the font (CFF outlines). It writes no WOFF and stamps
// `head.modified` with the time, so this tool takes its tables, sets
// `modified` to the fixed `created` date, recomputes the checksums, and
// wraps the tables in WOFF 1.0 itself (zlib per table). The output is the
// same bytes on every run.

import { writeFileSync } from "node:fs";
import { deflateSync } from "node:zlib";
import { Font, Glyph as FontGlyph, Path, parse } from "opentype.js/dist/opentype.mjs";
import { allGlyphs, type Glyph } from "./apple-glyphs.ts";

/** One cut of the font: its name, file and dot size in font units. */
interface Cut {
  family: string;
  file: string;
  dotWidth: number;
  dotHeight: number;
}

const DOT_HEIGHT = 192;
const CUTS: Cut[] = [
  { family: "hg-apple", file: "hg-apple.woff", dotWidth: 192, dotHeight: DOT_HEIGHT },
  { family: "hg-apple-80", file: "hg-apple-80.woff", dotWidth: 128, dotHeight: DOT_HEIGHT },
];

const COLUMNS = 7;
const ROWS = 8;
const UNITS_PER_EM = ROWS * DOT_HEIGHT; // 1536: the em is one text row.
const ASCENDER = 7 * DOT_HEIGHT; // the top of the cell
const DESCENDER = -DOT_HEIGHT; // the bottom of the blank eighth row
// 20 December 2026, the day the design was approved: the fonts' `created`
// and `modified` dates, so every run writes the same bytes.
const CREATED = Math.floor(Date.UTC(2026, 11, 20) / 1000);

function square(path: Path, x0: number, y0: number, x1: number, y1: number): void {
  // Counter-clockwise, as CFF outlines wind.
  path.moveTo(x0, y0);
  path.lineTo(x1, y0);
  path.lineTo(x1, y1);
  path.lineTo(x0, y1);
  path.close();
}

function hole(path: Path, x0: number, y0: number, x1: number, y1: number): void {
  // Clockwise, so it cuts out of the square around it.
  path.moveTo(x0, y0);
  path.lineTo(x0, y1);
  path.lineTo(x1, y1);
  path.lineTo(x1, y0);
  path.close();
}

/** The dots a glyph lights, as `[column, row]` in the 7 x 8 cell. */
function litDots(glyph: Exclude<Glyph, { kind: "rect" }>): [number, number][] {
  const lit: [number, number][] = [];
  if (glyph.kind === "table") {
    if (!/^[0-9a-f]{14}$/.test(glyph.rows)) throw new Error(`apple-font: a table glyph is 14 hex digits, got ${glyph.rows}`);
    for (let row = 0; row < 7; row++) {
      const bits = parseInt(glyph.rows.slice(row * 2, row * 2 + 2), 16);
      if (bits > 0x1f) throw new Error(`apple-font: a table row is 5 dots, got ${glyph.rows}`);
      for (let q = 0; q < 5; q++) if (bits & (16 >> q)) lit.push([q + 1, row]);
    }
  } else {
    glyph.rows.forEach((line, row) => {
      [...line].forEach((dot, column) => {
        if (dot === "#") lit.push([column, row]);
      });
    });
  }
  return lit;
}

function drawGlyph(cut: Cut, glyph: Glyph): Path {
  const path = new Path();
  const advance = COLUMNS * cut.dotWidth;
  if (glyph.kind === "rect") {
    const [left, right] = glyph.x;
    const [top, bottom] = glyph.y;
    const height = ASCENDER - DESCENDER;
    square(path, Math.round(left * advance), Math.round(ASCENDER - bottom * height), Math.round(right * advance), Math.round(ASCENDER - top * height));
    return path;
  }
  for (const [column, row] of litDots(glyph)) {
    const x0 = column * cut.dotWidth;
    const yTop = ASCENDER - row * cut.dotHeight;
    square(path, x0, yTop - cut.dotHeight, x0 + cut.dotWidth, yTop);
  }
  return path;
}

function drawFont(cut: Cut): Font {
  const advanceWidth = COLUMNS * cut.dotWidth;
  const notdef = new Path();
  // A hollow box, though a browser shows the next font in the stack for a
  // character this font lacks.
  square(notdef, cut.dotWidth, 0, 6 * cut.dotWidth, ASCENDER - cut.dotHeight);
  hole(notdef, 2 * cut.dotWidth, cut.dotHeight, 5 * cut.dotWidth, ASCENDER - 2 * cut.dotHeight);
  const glyphs = [new FontGlyph({ name: ".notdef", advanceWidth, path: notdef })];
  const sorted = [...allGlyphs()].sort(([a], [b]) => a.codePointAt(0)! - b.codePointAt(0)!);
  for (const [ch, glyph] of sorted) {
    const code = ch.codePointAt(0)!;
    glyphs.push(
      new FontGlyph({ name: `uni${code.toString(16).toUpperCase().padStart(4, "0")}`, unicode: code, advanceWidth, path: drawGlyph(cut, glyph) }),
    );
  }
  return new Font({
    familyName: cut.family,
    styleName: "Regular",
    unitsPerEm: UNITS_PER_EM,
    ascender: ASCENDER,
    descender: DESCENDER,
    glyphs,
    createdTimestamp: CREATED,
    designer: "Hyperground authors",
    manufacturer: "Hyperground authors",
    license: "MIT OR Apache-2.0",
    version: "1.000",
    tables: {
      os2: {
        usWinAscent: ASCENDER,
        usWinDescent: -DESCENDER,
        sTypoLineGap: 0,
        // REGULAR (64) and USE_TYPO_METRICS (128): every platform takes the
        // line from the typographic metrics, one text row.
        fsSelection: 64 | 128,
      },
    },
  });
}

// ---- SFNT and WOFF 1.0 ----

interface Table {
  tag: string;
  data: Uint8Array;
}

const pad4 = (n: number) => (n + 3) & ~3;

function checksum(bytes: Uint8Array): number {
  const padded = new Uint8Array(pad4(bytes.length));
  padded.set(bytes);
  const view = new DataView(padded.buffer);
  let sum = 0;
  for (let i = 0; i < padded.length; i += 4) sum = (sum + view.getUint32(i)) >>> 0;
  return sum;
}

function readSfnt(buffer: ArrayBuffer): { flavor: number; tables: Table[] } {
  const view = new DataView(buffer);
  const flavor = view.getUint32(0);
  const count = view.getUint16(4);
  const tables: Table[] = [];
  for (let i = 0; i < count; i++) {
    const at = 12 + i * 16;
    const tag = String.fromCharCode(view.getUint8(at), view.getUint8(at + 1), view.getUint8(at + 2), view.getUint8(at + 3));
    const offset = view.getUint32(at + 8);
    const length = view.getUint32(at + 12);
    tables.push({ tag, data: new Uint8Array(buffer.slice(offset, offset + length)) });
  }
  tables.sort((a, b) => (a.tag < b.tag ? -1 : a.tag > b.tag ? 1 : 0));
  return { flavor, tables };
}

/** The tables laid out as one SFNT file, in tag order. */
function writeSfnt(flavor: number, tables: Table[]): Uint8Array {
  const count = tables.length;
  const entrySelector = Math.floor(Math.log2(count));
  const searchRange = 2 ** entrySelector * 16;
  let size = 12 + 16 * count;
  for (const table of tables) size += pad4(table.data.length);
  const out = new Uint8Array(size);
  const view = new DataView(out.buffer);
  view.setUint32(0, flavor);
  view.setUint16(4, count);
  view.setUint16(6, searchRange);
  view.setUint16(8, entrySelector);
  view.setUint16(10, count * 16 - searchRange);
  let offset = 12 + 16 * count;
  tables.forEach((table, i) => {
    const at = 12 + i * 16;
    for (let k = 0; k < 4; k++) view.setUint8(at + k, table.tag.charCodeAt(k));
    view.setUint32(at + 4, checksum(table.data));
    view.setUint32(at + 8, offset);
    view.setUint32(at + 12, table.data.length);
    out.set(table.data, offset);
    offset += pad4(table.data.length);
  });
  return out;
}

/** Sets `head.modified` to `head.created` and recomputes `checkSumAdjustment`
 *  over the whole font, as the OpenType spec defines it. */
function settleHead(flavor: number, tables: Table[]): void {
  const head = tables.find((table) => table.tag === "head");
  if (!head) throw new Error("apple-font: the font has no head table");
  const view = new DataView(head.data.buffer, head.data.byteOffset, head.data.byteLength);
  view.setUint32(8, 0); // checkSumAdjustment, zero while summing
  view.setUint32(28, view.getUint32(20)); // modified = created (LONGDATETIME, 8 bytes)
  view.setUint32(32, view.getUint32(24));
  const whole = checksum(writeSfnt(flavor, tables));
  view.setUint32(8, (0xb1b0afba - whole) >>> 0);
}

function writeWoff(flavor: number, tables: Table[]): Uint8Array {
  const count = tables.length;
  const blocks = tables.map((table) => {
    const packed = deflateSync(table.data, { level: 9 });
    return packed.length < table.data.length ? new Uint8Array(packed) : table.data;
  });
  let size = 44 + 20 * count;
  for (const block of blocks) size += pad4(block.length);
  let sfntSize = 12 + 16 * count;
  for (const table of tables) sfntSize += pad4(table.data.length);
  const out = new Uint8Array(size);
  const view = new DataView(out.buffer);
  view.setUint32(0, 0x774f4646); // "wOFF"
  view.setUint32(4, flavor);
  view.setUint32(8, size);
  view.setUint16(12, count);
  view.setUint16(14, 0);
  view.setUint32(16, sfntSize);
  view.setUint16(20, 1); // font version 1.0
  view.setUint16(22, 0);
  // No metadata block and no private block: offsets and lengths stay 0.
  let offset = 44 + 20 * count;
  tables.forEach((table, i) => {
    const at = 44 + i * 20;
    const block = blocks[i]!;
    for (let k = 0; k < 4; k++) view.setUint8(at + k, table.tag.charCodeAt(k));
    view.setUint32(at + 4, offset);
    view.setUint32(at + 8, block.length);
    view.setUint32(at + 12, table.data.length);
    view.setUint32(at + 16, checksum(table.data));
    out.set(block, offset);
    offset += pad4(block.length);
  });
  return out;
}

// ---- Make both cuts ----

const glyphCount = allGlyphs().size;
for (const cut of CUTS) {
  const { flavor, tables } = readSfnt(drawFont(cut).toArrayBuffer());
  settleHead(flavor, tables);
  const woff = writeWoff(flavor, tables);

  // Read the file back as a browser would, and check what it holds.
  const back = parse(woff.buffer.slice(woff.byteOffset, woff.byteOffset + woff.byteLength) as ArrayBuffer);
  if (back.glyphs.length !== glyphCount + 1) {
    throw new Error(`apple-font: ${cut.file} holds ${back.glyphs.length} glyphs, expected ${glyphCount + 1}`);
  }
  if (back.unitsPerEm !== UNITS_PER_EM || back.ascender !== ASCENDER || back.descender !== DESCENDER) {
    throw new Error(`apple-font: ${cut.file} has the wrong metrics`);
  }
  for (const ch of ["A", "g", "`", "\u2588", "\u2713"]) {
    const glyph = back.charToGlyph(ch);
    if (glyph.name === ".notdef" || glyph.advanceWidth !== COLUMNS * cut.dotWidth || glyph.path.commands.length === 0) {
      throw new Error(`apple-font: ${cut.file} draws ${JSON.stringify(ch)} wrongly`);
    }
  }

  writeFileSync(new URL(`../public/${cut.file}`, import.meta.url), woff);
  console.log(`apple-font: public/${cut.file}, ${glyphCount} characters, ${woff.length} bytes`);
}
