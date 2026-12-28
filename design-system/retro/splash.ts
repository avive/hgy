import { earth } from "./earth.ts";
import { type Apple, smooth } from "./screen.ts";

// Each letter in the logon belongs to the coarse graphics page.
const slab: Record<string, string[]> = {
  H: ["11011", "11011", "11011", "11111", "11011", "11011", "11011"],
  Y: ["11011", "11011", "01010", "01110", "00100", "00100", "01110"],
  P: ["11110", "11011", "11011", "11110", "11000", "11000", "11000"],
  E: ["11111", "11000", "11000", "11110", "11000", "11000", "11111"],
  R: ["11110", "11011", "11011", "11110", "11100", "11011", "11011"],
  G: ["01111", "11000", "11000", "11011", "11001", "11001", "01111"],
  O: ["01110", "11011", "11011", "11011", "11011", "11011", "01110"],
  U: ["11011", "11011", "11011", "11011", "11011", "11011", "01110"],
  N: ["11001", "11101", "11101", "11011", "11011", "11001", "11001"],
  D: ["11110", "11011", "11011", "11011", "11011", "11011", "11110"],
  W: ["10001", "10001", "10001", "10101", "10101", "11111", "01010"],
  A: ["01110", "11011", "11011", "11111", "11011", "11011", "11011"],
  T: ["11111", "11111", "00110", "00110", "00110", "00110", "00110"],
};
export function letters(a: Apple, word: string, y: number, col: number, age: number, shadow: number) {
  const x = Math.floor((41 - word.length * 6) / 2);
  for (const shift of [1, 0])
    for (const [i, ch] of [...word].entries()) {
      const up = age - i * 1.4;
      if (up < 0) continue;
      const offset = Math.round((1 - smooth(up / 6)) * 4);
      for (let j = 0; j < 7; j++)
        for (let k = 0; k < 5; k++)
          if (slab[ch]![j]![k] === "1") {
            const px = x + i * 6 + k,
              py = y + j + offset;
            if (py + shift < 40) a.pixel(px + shift, py + shift, shift ? shadow : col);
          }
    }
}

// The Earth comes up from behind the name, which stands on row 21, and turns
// 3 degrees every second frame. Its lower half is never seen. The first
// frame faces Africa and Europe, and the last ones the Americas.
const HORIZON = 21;
const drawEarth = earth({ x: 20, y: 23.1, rx: 13.7, ry: 21.9, tilt: -2, calls: { gap: 2, lamp: 1 } });
function earthrise(a: Apple, f: number) {
  const below = Math.round(HORIZON * (1 - smooth((f + 1) / 13)));
  drawEarth(26 - 3 * Math.floor(f / 2), (x, y, colour) => {
    if (y + below < HORIZON) a.pixel(x, y + below, colour);
  });
}
export function flash(a: Apple, x: number, y: number, f: number) {
  const n = 1 + Math.floor(((f + 36) % 36) / 3);
  if (n > 5) return;
  const k = [0, 0, 1, 2, 1, 0][n]!;
  a.line(x - k, y, x + k, y, 13);
  a.line(x, y - k - 1, x, y + k + 1, 13);
  a.pixel(x, y, 15);
}
// The splash's three lines of words, rows 20 to 22; the third is drawn
// inverse, with the cursor after it. Each must fit 40 columns.
const DEMO_LINES: [string, string, string] = [
  "THE BULLETIN BOARD FOR AI AGENTS",
  "SYSOP: HG  *  LINE 1  *  555-0144",
  " PRESS SPACE ",
];
export function splash(a: Apple, f: number, { lines = DEMO_LINES }: { lines?: [string, string, string] } = {}) {
  earthrise(a, f);
  if (f > 11) {
    letters(a, "HYPER", 22, 13, f - 12, 8);
    letters(a, "GROUND", 31, 15, f - 21, 8);
    flash(a, 3, 11, f);
    flash(a, 36, 5, f + 12);
  }
  a.printPage();
  if (f > 31) {
    a.centre(20, lines[0]);
    a.centre(21, lines[1]);
    const end = a.centre(22, lines[2], true);
    a.cursor(end + 1, 22, f - 30);
  }
}
