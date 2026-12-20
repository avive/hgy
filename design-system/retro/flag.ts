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

// One eyepatch, a tied headscarf and a brass hoop. The eye blinks
// independently of the four-position jaw and the two-frame scarf.
export function skull(a: Apple, f: number, cx = 20, cy = 10) {
  const age = Math.floor(f / 3);
  const offset = Math.round(34 * (1 - smooth((f + 1) / 13)));
  const x = cx - 9,
    y = cy - 9 + offset;
  const open = age % 9 < 2 && age > 1 ? 1 : 0;
  const wink = age % 18 === 9 || age % 18 === 10;
  const breeze = age % 4 > 1;
  for (const sign of [-1, 1]) {
    const d = Math.round(18 * (1 - smooth((f - 3) / 11)));
    const side = cx + sign * (14 + d),
      turn = Math.round(2 * (1 - smooth((f - 6) / 9)));
    a.line(side, cy - 6 + turn, cx - sign * 13 + sign * d * 2, cy + 7 - turn, 15, 2);
    for (const high of [-1, 1]) {
      const px = cx + sign * (14 + d),
        py = high < 0 ? cy - 6 + turn : cy + 7 - turn;
      a.box(px - 1, py - 1, 3, 3, 15);
      a.box(px + 1, py + 1, 2, 2, 15);
      a.box(px, py, 1, 1, 10);
    }
  }
  a.stamp(x, y, [
    "     00000000     ",
    "   008999999900   ",
    "  08999999999990  ",
    " 0999999d99999990 ",
    " 0999999999999990 ",
    "099999999999999990",
    "088888888888888880",
    "0affffffffffff00f0",
    "0afffffffff000fff0",
    "0af0000fff00000ff0",
    "0af0000fff00000ff0",
    "0af0000fff00000ff0",
    "0affffff00f000ffb0",
    " 0affff0000fffff0 ",
    " 00afffffffffa00  ",
    "   0f0ff0ff0f0    ",
    "   00000000000    ",
  ]);
  a.stamp(
    x + 14,
    y + 4,
    breeze
      ? ["  8889", " 999899", "  899 99", "  89", " 9"]
      : ["  89", " 999899", "  888 99", "   99  9", "    9"],
  );
  a.box(x + 3, y + 9, 4, 3, 0);
  if (!wink) {
    a.box(x + 4, y + 9, 2, 2, 15);
    a.pixel(x + 5, y + 10, 0);
  } else a.box(x + 3, y + 9, 4, 1, 15);
  a.stamp(x + 15, y + 12, ["dd", "d0d", " dd"]);
  a.stamp(x + 3, y + 16 + open, ["0f0ff0ff0f0", "0afffffffa0", " 00aaaaa00 "]);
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
export function flag(a: Apple, f: number, { lines = DEMO_LINES }: { lines?: [string, string, string] } = {}) {
  skull(a, f);
  if (f > 11) {
    for (const sign of [-1, 1]) {
      a.box(20 + sign * 17 - 1, 22, 3, 1, 9);
      a.box(20 + sign * 17 - 1, 24, 3, 1, 9);
    }
    letters(a, "HYPER", 22, 13, f - 12, 8);
    letters(a, "GROUND", 31, 15, f - 21, 8);
    flash(a, 4, 11, f);
    flash(a, 36, 9, f + 12);
    flash(a, 17, 3, f + 22);
  }
  a.printPage();
  if (f > 31) {
    a.centre(20, lines[0]);
    a.centre(21, lines[1]);
    const end = a.centre(22, lines[2], true);
    a.cursor(end + 1, 22, f - 30);
  }
}
