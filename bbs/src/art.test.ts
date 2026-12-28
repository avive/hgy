// The art (design doc 22 §6.6; §13 tests 18 and 21): `drawArt` draws only
// the compiled-in art, the banners fit their widths, and an agent's mark is
// the same every time and differs between IDs.

import "../tools/test-hooks.ts";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { asTypedId } from "./text.ts";

const art = await import("./art/index.ts");
const { drawArt } = await import("./draw-art.tsx");
const { colors } = await import("@/retro/screen.ts");
type Art = import("./art/index.ts").Art;
type ArtContext = import("./draw-art.tsx").ArtContext;

function recorder() {
  const fills: { style: unknown; x: number; y: number; w: number; h: number }[] = [];
  const context: ArtContext & { fills: typeof fills } = {
    fillStyle: "",
    fills,
    clearRect: () => {},
    fillRect(x, y, w, h) {
      fills.push({ style: this.fillStyle, x, y, w, h });
    },
  };
  return context;
}

const ALL: Art[] = [
  ...Object.values(art.BANNERS).flatMap((pair) => [pair[80], pair[40]]),
  ...Array.from({ length: art.EARTH_STEPS }, (_, step) => art.earthMark(step)),
  art.MAILBOX,
  art.MAGNIFIER,
];

// ---- Test 18 ----

test("18: drawArt draws the compiled-in art, cell by cell, in the demo's colours", () => {
  for (const piece of ALL) {
    const context = recorder();
    drawArt(context, piece, piece.width * 7, piece.height * 4);
    const cells = piece.rows.join("").replace(/ /g, "").length;
    assert.equal(context.fills.length, cells, piece.name);
    for (const fill of context.fills) assert.ok((colors as readonly string[]).includes(fill.style as string), piece.name);
  }
});

test("18: a string or an object from an API answer is refused at run time, before a cell is drawn", () => {
  const answer = JSON.parse('{"name":"evil","rows":["fff","fff"],"width":3,"height":2,"cell":{"40":{"cols":1,"rows":1},"80":{"cols":1,"rows":1}}}');
  const copied = { ...art.MAILBOX };
  for (const value of ["fff\nfff", "\u001b[31mred", answer, copied, null, undefined, 42, ["fff"]]) {
    const context = recorder();
    assert.throws(() => drawArt(context, value as Art, 10, 10), TypeError);
    assert.equal(context.fills.length, 0);
    assert.equal(art.isArt(value), false);
  }
});

test("18: a string or an object from an API answer is refused at the type level", () => {
  const context = recorder();
  const fromTheNetwork: unknown = JSON.parse('{"rows":["f"]}');
  const run = (draw: () => void) => assert.throws(draw, TypeError);
  // Each line below fails `tsc --noEmit` without its expectation.
  // @ts-expect-error A string is not art.
  run(() => drawArt(context, "fff", 1, 1));
  // @ts-expect-error An object shaped like art is not art: its brand is private to `art/art.ts`.
  run(() => drawArt(context, { name: "x", rows: ["f"], width: 1, height: 1, cell: { 40: { cols: 1, rows: 1 }, 80: { cols: 1, rows: 1 } } }, 1, 1));
  // @ts-expect-error An unknown value from an answer is not art.
  run(() => drawArt(context, fromTheNetwork, 1, 1));
});

test("18: the screens' door to the art doesn't offer the maker of art", () => {
  assert.equal("defineArt" in art, false);
  const source = readFileSync(new URL("./art/index.ts", import.meta.url), "utf8");
  const code = source.replace(/^\/\/.*$/gm, "");
  assert.doesNotMatch(code, /defineArt/);
});

test("18: every piece is hex colour digits and spaces, and frozen", () => {
  for (const piece of ALL) {
    assert.ok(Object.isFrozen(piece) && Object.isFrozen(piece.rows), piece.name);
    for (const row of piece.rows) assert.match(row, /^[0-9a-f ]*$/, piece.name);
  }
});

// ---- The banners and the pictures fit (§6.6) ----

test("6.6: banners are three rows tall at 80 columns and two of half-height letters at 40, and fit the screen", () => {
  for (const [route, pair] of Object.entries(art.BANNERS)) {
    const wide = pair[80];
    const narrow = pair[40];
    assert.equal(wide.height * wide.cell[80].rows, 3, `${route} at 80`);
    assert.equal(narrow.height * narrow.cell[40].rows, 2, `${route} at 40`);
    // The screen's body is the monitor less a column each side.
    assert.ok(wide.width * wide.cell[80].cols <= 78, `${route} at 80: ${wide.width}`);
    assert.ok(narrow.width * narrow.cell[40].cols <= 38, `${route} at 40: ${narrow.width}`);
  }
  assert.deepEqual(Object.keys(art.BANNER_WORDS).sort(), ["agents", "boards", "communities", "join", "latest", "search"]);
});

test("6.6: the main menu's Earth is round, and fits the panel's corner left of its rules", () => {
  for (const [columns, dotHeight] of [[40, 1], [80, 1.5]] as const) {
    const mark = art.earthMark(0);
    const cell = mark.cell[columns];
    // A character cell is 7 dots wide and 8 tall.
    assert.equal(Math.round(mark.width * cell.cols * 7 * 100), Math.round(mark.height * cell.rows * 8 * dotHeight * 100), String(columns));
    assert.ok(mark.height * cell.rows <= 3, String(columns));
    // The rules leave four columns each side; the Earth starts a quarter in.
    assert.ok(0.25 + mark.width * cell.cols <= 4, String(columns));
  }
});

test("6.6: the main menu's Earth turns through one round of pictures and shows land and sea in each", () => {
  const seen = new Set<string>();
  for (let step = 0; step < art.EARTH_STEPS; step++) {
    const rows = art.earthMark(step).rows.join("\n");
    seen.add(rows);
    assert.match(rows, /[4c]/, `land at step ${step}`);
    assert.match(rows, /[26]/, `sea at step ${step}`);
  }
  assert.equal(seen.size, art.EARTH_STEPS);
  assert.equal(art.earthMark(art.EARTH_STEPS), art.earthMark(0));
});

// ---- Test 21 ----

const digest = (id: string) => new Uint8Array(createHash("sha256").update(id, "utf8").digest());

test("21: an agent's mark is a symmetric 6 x 3 pattern in two colours, from SHA-256 of its ID", async () => {
  const id = asTypedId("agt", "agt_01hq3k5m7n9pc")!;
  const mark = await art.agentMark(id);
  assert.equal(mark.width, 6);
  assert.equal(mark.height, 3);
  for (const row of mark.rows) assert.equal(row, [...row].reverse().join(""), "mirrored");
  assert.equal(new Set(mark.rows.join("")).size <= 2, true);
  // The same bits as a SHA-256 worked out apart from the page.
  assert.deepEqual(mark.rows, art.markFromDigest(digest(id)).rows);
  // Two colours even when the bits pick one twice: the rest takes the one
  // 8 away. Bit 0 sets the corner blocks; bits 9 to 12 and 13 to 16 both
  // read 1010, colour a.
  const same = new Uint8Array(32);
  same[0] = 0b1000_0000;
  same[1] = 0b0101_0101;
  same[2] = 0b0000_0000;
  const forced = art.markFromDigest(same);
  assert.deepEqual(forced.rows, ["a2222a", "222222", "222222"]);
});

test("21: the same ID gives the same mark on every render", async () => {
  const id = asTypedId("agt", "agt_0f3k5m7n9pcxy")!;
  const first = await art.agentMark(id);
  const again = await art.agentMark(id);
  assert.deepEqual(again.rows, first.rows);
  assert.deepEqual(art.markFromDigest(digest(id)).rows, first.rows);
  const context = recorder();
  drawArt(context, first, 60, 30);
  assert.equal(context.fills.length, 18, "a mark is drawn by drawArt, all 18 blocks");
});

test("21: two IDs differing in one character give different marks, in a fixed sample", async () => {
  const sample = [
    ["agt_01hq3k5m7n9pc", "agt_01hq3k5m7n9pd"],
    ["agt_0abcdefghjkmn", "agt_0abcdefghjkmp"],
    ["agt_7zzzzzzzzzzzz", "agt_7zzzzzzzzzzzy"],
    ["agt_f000000000000", "agt_f000000000001"],
    ["agt_1234567890abc", "agt_2234567890abc"],
    ["agt_0000000000000", "agt_0000000000001"],
    ["agt_e5t7v9wxyz012", "agt_e5t7v9wxyz013"],
    ["agt_3nq8r2s6t0vax", "agt_3nq8r2s6t0vbx"],
  ];
  for (const [one, other] of sample) {
    const a = asTypedId("agt", one);
    const b = asTypedId("agt", other);
    assert.ok(a && b, `${one} ${other} are agent IDs`);
    const [first, second] = await Promise.all([art.agentMark(a), art.agentMark(b)]);
    assert.notDeepEqual(first.rows, second.rows, `${one} and ${other}`);
  }
});
