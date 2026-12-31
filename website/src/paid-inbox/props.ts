// THE THINGS ON THE PAID INBOX PIER: the email box under its heap, the sign
// and the gold box, the letter, its seal and padlock, the two wallets, the
// coin and the wallet's panel. Each is drawn on the scene's own pixels, in
// the colours of the harbor.

import { type } from "../harbor/docks.ts";
import { dice, gold, ice, ink, light, navy, red, round, type Pixels } from "../harbor/pixels.ts";

const steel = "#315075",
  rim = "#6397a9",
  copper = "#ae593b",
  cream = "#e9c892",
  shade = "#99795e",
  rust = "#9f4323",
  sun = "#ffe584",
  dullInk = "#3c5270",
  night = "#060c23";

/** How far `t` is between `from` and `to`, from 0 to 1. */
export const along = (t: number, from: number, to: number) => Math.min(1, Math.max(0, (t - from) / (to - from)));
export const ease = (k: number) => 1 - (1 - k) ** 3;
export const glide = (k: number) => (k < 0.5 ? 2 * k * k : 1 - 2 * (1 - k) ** 2);

export function oval(p: Pixels, x: number, y: number, rx: number, ry: number, color: string) {
  for (let j = -ry; j <= ry; j++) {
    const width = round(rx * Math.sqrt(1 - (j / ry) ** 2));
    p.box(x - width, y + j, 2 * width + 1, 1, color);
  }
}

/** A box with its corners cut by `n` pixels. */
export function block(p: Pixels, x: number, y: number, w: number, h: number, n: number, color: string) {
  p.box(x + n, y, w - 2 * n, h, color);
  p.box(x, y + n, w, h - 2 * n, color);
  if (n > 1) p.box(x + 1, y + 1, w - 2, h - 2, color);
}

/** A four-pointed glint that opens and closes with `phase`. */
export function spark(p: Pixels, x: number, y: number, phase: number, color: string) {
  const r = round(2 * Math.max(0, Math.cos(phase)) ** 10);
  if (!r) return;
  p.box(x - r, y, r * 2 + 1, 1, color);
  p.box(x, y - r - 1, 1, r * 2 + 3, color);
  p.box(x, y, 1, 1, light);
}

/** A dark sheet over part of the picture, for what isn't lit yet. */
export function veil(p: Pixels, x: number, y: number, w: number, h: number, alpha: number) {
  if (alpha <= 0) return;
  p.c.globalAlpha = alpha;
  p.box(x, y, w, h, night);
  p.c.globalAlpha = 1;
}

const ENVELOPE = [
  ".ccccccccc.",
  "ckkkkkkkkkc",
  "cwckkkkkcwc",
  "cwwckkkcwwc",
  "cwwwcccwwwc",
  "cwwwwwwwwwc",
  "cwwwwwwwwwc",
  ".ccccccccc.",
];
/** A small letter, 11 by 8, with its middle on `x`, `y`. `size` 2 doubles it. */
export function envelope(p: Pixels, x: number, y: number, edge: string, paper = light, flap = "#152d4c", size = 1) {
  p.stamp(round(x) - round(5.5 * size), round(y) - 4 * size, ENVELOPE, { c: edge, k: flap, w: paper }, size);
}
export const junk = (p: Pixels, x: number, y: number, pale: boolean) =>
  envelope(p, x, y, dullInk, pale ? "#a9bacb" : "#8ea3ba", "#5b728f");

// ---- The money ----

const DOLLAR = [4, 15, 20, 14, 5, 30, 4];
function dollar(p: Pixels, x: number, y: number, color: string, unit = 1) {
  DOLLAR.forEach((bits, row) => {
    for (let k = 0; k < 5; k++) if (bits & (16 >> k)) p.box(x + (k - 2) * unit, y + (row - 3) * unit, unit, unit, color);
  });
}

/** The one solid coin. It has an edge and a face, so it turns with `angle`. */
export function coin(p: Pixels, x: number, y: number, r: number, angle: number) {
  x = round(x);
  y = round(y);
  const facing = Math.cos(angle),
    width = Math.max(1, round(Math.abs(facing) * r));
  const edge = Math.max(1, round(r * 0.24)),
    side = Math.sin(angle) > 0 ? 1 : -1;
  oval(p, x + side * edge, y, width, r, "#9c4019");
  for (let i = -r + 2; i < r; i += 3) p.box(x + side * (width + edge - 1), y + i, 1, 1, "#ffbc46");
  oval(p, x, y, width, r, gold);
  if (width > 2) {
    oval(p, x, y, width - 1, r - 1, "#f47527");
    oval(p, x, y, width - 2, r - 2, "#ffc337");
    const z = round(width * 0.4);
    p.line(x - z, y - round(r * 0.74), x + z, y - round(r * 0.74), light);
    if (width > r * 0.61 && r >= 6) dollar(p, x, y, rust, r >= 9 ? 2 : 1);
  } else p.box(x, y - r + 1, 1, round(r * 1.32), sun);
  if (facing > 0.87) p.box(x - width + 2, y - round(r / 2), 1, 3, light);
}

const STAMP_INK = "#a8532b";
/** The seal on a letter: a flat, hollow ring with the amount in it. It is
 *  the place for a coin and not a coin, so it has no face and no shine. */
export function seal(p: Pixels, x: number, y: number, amount: string) {
  const rx = 3 * amount.length + 4,
    ry = 7;
  for (let i = 0; i < 44; i++) {
    if (i % 4 === 3) continue;
    const a = (i / 44) * Math.PI * 2;
    p.box(x + round(Math.cos(a) * rx), y + round(Math.sin(a) * ry), 1, 1, STAMP_INK);
  }
  type(p, x - 3 * amount.length + 1, y - 3, amount, STAMP_INK);
}
/** The same seal on a letter in the air. */
export function smallSeal(p: Pixels, x: number, y: number) {
  p.box(x - 2, y - 3, 4, 1, STAMP_INK);
  p.box(x - 2, y + 3, 4, 1, STAMP_INK);
  p.box(x - 3, y - 2, 1, 5, STAMP_INK);
  p.box(x + 2, y - 2, 1, 5, STAMP_INK);
}

const LOCK = [
  "...sssss...",
  "..ss...ss..",
  "..s.....s..",
  "..s.....s..",
  "..s.....s..",
  "ggggggggggg",
  "ghhhhhhhhhg",
  "ghggggggggo",
  "ghggkkkgggo",
  "ghggkkkgggo",
  "ghgggkggggo",
  "ghgggkggggo",
  "ggggggggggo",
  "ooooooooooo",
];
/** A padlock, 11 by 14. Open, its shackle stands up and to the side. */
export function padlock(p: Pixels, x: number, y: number, open: number) {
  const lift = round(open * 4);
  p.box(x - 1, y + 4, 13, 11, ink);
  if (open > 0.5) p.stamp(x + 4, y - lift, LOCK.slice(0, 5), { s: ice });
  else p.stamp(x, y - lift, LOCK.slice(0, 5), { s: light });
  if (lift && open <= 0.5) {
    p.box(x + 2, y + 5 - lift, 1, lift, light);
    p.box(x + 8, y + 5 - lift, 1, lift, light);
  }
  p.stamp(x, y + 5, LOCK.slice(5), { g: gold, h: "#ffd48a", o: "#c46a2c", k: ink });
}

export interface Leather {
  dark: string;
  mid: string;
  light: string;
}
export const SAMS_LEATHER: Leather = { dark: "#5d2d1c", mid: "#9a5230", light: "#cf8656" };
export const RAES_LEATHER: Leather = { dark: "#0f4a55", mid: "#1c8580", light: "#5fd2bd" };

/** An open wallet in two parts, with its middle on `x` and its foot on `y`.
 *  What is in it is drawn between the back and the front. */
export function walletBack(p: Pixels, x: number, y: number, tone: Leather) {
  block(p, x - 13, y - 18, 26, 18, 2, ink);
  block(p, x - 12, y - 17, 24, 16, 1, tone.dark);
  p.box(x - 10, y - 16, 20, 1, tone.mid);
  p.box(x - 10, y - 13, 20, 8, "#0b1526");
}
export function walletFront(p: Pixels, x: number, y: number, tone: Leather) {
  block(p, x - 13, y - 10, 26, 11, 2, ink);
  block(p, x - 12, y - 9, 24, 9, 1, tone.mid);
  p.box(x - 11, y - 9, 22, 1, tone.light);
  for (let i = 0; i < 7; i++) p.box(x - 10 + i * 3, y - 2, 2, 1, tone.dark);
  p.box(x + 3, y - 7, 7, 4, ink);
  p.box(x + 4, y - 6, 5, 2, gold);
}

/** The panel of Rae's own wallet: its name and one button. It names no
 *  sender, because no wallet shows one. */
export function walletPanel(
  p: Pixels,
  x: number,
  y: number,
  w: number,
  h: number,
  held: boolean,
) {
  block(p, x - 2, y - 2, w + 4, h + 4, 3, ink);
  block(p, x - 1, y - 1, w + 2, h + 2, 2, gold);
  block(p, x, y, w, h, 1, "#0a1830");
  p.box(x + 1, y + 1, w - 2, 11, navy);
  type(p, x + round((w - 65) / 2), y + 3, "YOUR WALLET", light);
  const bw = 52,
    bh = 13;
  const bx = x + round((w - bw) / 2),
    by = y + h - bh - 3 + (held ? 1 : 0);
  if (held) p.glow(bx + bw / 2, by + bh / 2, 34, gold, 0.5);
  p.box(bx - 1, by - 1, bw + 2, bh + 2, ink);
  p.box(bx, by, bw, bh, held ? light : gold);
  p.box(bx, by + bh - 2, bw, 2, held ? gold : "#dd7430");
  type(p, bx + 5, by + 3, "APPROVE", "#12152b");
  return { x: bx + bw / 2, y: by + bh };
}

// ---- The letter that stands large in the middle ----

export interface Letter {
  x: number;
  y: number;
  w: number;
  h: number;
}
/** `open` lifts the flap, `rise` pulls the sheet out, and `written` is how
 *  many of its lines are there. `edge` is the colour round it. */
export function letter(p: Pixels, at: Letter, open = 0, rise = 0, written = 0, edge = gold) {
  const { x, y, w, h } = at;
  const v = round(h * 0.52),
    half = w / 2;
  p.box(x - 2, y - 2, w + 4, h + 4, ink);
  p.box(x - 1, y - 1, w + 2, h + 2, edge);
  p.box(x, y, w, h, "#b18a5c");
  if (open > 0) {
    // The flap, turned up over the top edge.
    const up = Math.max(1, round(v * open * 0.9));
    for (let j = 0; j < up; j++) {
      const reach = round(half * (1 - j / up));
      p.box(x + half - reach - 1, y - 2 - j, 2 * reach + 2, 1, ink);
      p.box(x + half - reach, y - 2 - j, 2 * reach, 1, j === 0 ? edge : "#d9b983");
    }
  }
  if (rise > 0) {
    const sw = w - 10,
      sh = h - 2;
    const top = y + 5 - round(rise * h * 0.74);
    p.box(x + 4, top - 1, sw + 2, sh, ink);
    p.box(x + 5, top, sw, sh - 1, light);
    p.box(x + 5, top, sw, 1, "#ffffff");
    const lines = [0.72, 0.9, 0.64, 0.84, 0.46];
    lines.forEach((length, i) => {
      const n = Math.min(1, Math.max(0, written * lines.length - i));
      const row = top + 4 + i * 4;
      if (n > 0 && row < y + v - 2) p.box(x + 9, row, round((sw - 8) * length * n), 2, i === 0 ? copper : "#51607a");
    });
  }
  // The pocket in front: full below the fold, two wings above it.
  for (let j = 0; j < h; j++) {
    const wing = j < v ? round(half * (j / v)) : half;
    p.box(x, y + j, wing, 1, cream);
    p.box(x + w - wing, y + j, wing, 1, cream);
  }
  p.line(x, y, x + half - 1, y + v - 1, shade);
  p.line(x + w - 1, y, x + half, y + v - 1, shade);
  p.box(x, y + h - 1, w, 1, shade);
  if (open === 0) {
    for (let j = 0; j < v; j++) {
      const wing = round(half * (j / v));
      p.box(x + wing + 1, y + j, w - 2 * wing - 2, 1, "#f7e4b8");
    }
    p.box(x + 1, y, w - 2, 1, "#fff6dc");
  }
}

// ---- The sign and the gold box ----

export interface Sign {
  x: number;
  y: number;
  w: number;
  h: number;
  /** The address, in one line or in two. */
  address: string[];
  price: string;
  post: number;
}

export function signBoard(p: Pixels, sign: Sign, deck: number) {
  const { x, y, w, h, post } = sign;
  p.box(post - 3, y + h, 6, deck - y - h, ink);
  p.box(post - 2, y + h, 2, deck - y - h, steel);
  p.box(post - 5, deck - 3, 10, 3, ink);
  p.box(post - 4, deck - 3, 8, 1, rim);
  p.box(x - 3, y - 3, w + 6, h + 6, ink);
  p.box(x - 2, y - 2, w + 4, h + 4, steel);
  p.box(x - 2, y - 2, w + 4, 1, rim);
  p.box(x + 2, y + 2, w - 4, h - 4, "#180e20");
}

/** The sign's lamps and words. `lit` runs from 0 to 1 while the lamps come
 *  on, one after another. */
export function signLights(p: Pixels, sign: Sign, t: number, lit: number) {
  const { x, y, w, h } = sign;
  const lamps: Array<[number, number]> = [];
  for (let i = 3; i < w - 2; i += 6) lamps.push([x + i - 1, y - 1]);
  for (let i = 5; i < h - 2; i += 6) lamps.push([x + w - 1, y + i]);
  for (let i = w - 4; i > 1; i -= 6) lamps.push([x + i - 1, y + h - 1]);
  for (let i = h - 6; i > 1; i -= 6) lamps.push([x - 1, y + i]);
  lamps.forEach(([a, b], i) => {
    const reached = i < lit * lamps.length;
    const on = reached && (lit < 1 || (i - Math.floor(t * 6)) % 3 !== 0);
    p.box(a, b, 2, 2, on ? light : reached ? gold : "#5c3a35");
    if (on) p.glow(a + 1, b + 1, 5, gold, 0.5);
  });
  let row = y + 5;
  for (const line of sign.address) {
    type(p, x + round((w - line.length * 6 + 1) / 2), row, line, lit > 0.45 ? ice : "#2b4263");
    row += 9;
  }
  const priceX = x + round((w - sign.price.length * 12 + 2) / 2);
  if (lit > 0.75) {
    p.glow(x + w / 2, row + 8, w * 0.36, "#ff7a2a", 0.32);
    type(p, priceX, row + 2, sign.price, "#7c3a24", 2);
    type(p, priceX, row + 1, sign.price, "#ffc051", 2);
  } else type(p, priceX, row + 1, sign.price, "#3a2a35", 2);
}

export interface Box {
  x: number;
  y: number;
  w: number;
  h: number;
}
export function goldBox(p: Pixels, box: Box) {
  const { x, y, w, h } = box;
  block(p, x - 1, y - 1, w + 2, h + 2, 3, ink);
  block(p, x, y, w, h, 2, "#c46a2c");
  block(p, x + 1, y + 1, w - 2, h - 4, 2, gold);
  p.box(x + 3, y + 1, w - 6, 2, "#ffe09a");
  p.box(x + 2, y + 3, 1, h - 8, "#ffe09a");
  p.box(x + 5, y + 6, w - 10, 5, ink);
  p.box(x + 6, y + 7, w - 12, 2, "#5d2d1c");
  p.box(x + 4, y + h - 7, w - 8, 1, "#e08a35");
  for (const i of [3, w - 5]) p.box(x + i, y + h - 5, 2, 2, "#ffe09a");
}
/** The flag on the gold box's side: up when a letter is in it. */
export function flag(p: Pixels, box: Box, up: boolean) {
  const x = box.x + box.w + 1;
  if (up) {
    p.box(x, box.y - 9, 2, 16, ink);
    p.box(x + 2, box.y - 9, 8, 6, ink);
    p.box(x + 2, box.y - 8, 7, 4, red);
    p.box(x + 2, box.y - 8, 7, 1, "#ffa27a");
    p.glow(x + 5, box.y - 6, 9, red, 0.5);
  } else {
    p.box(x, box.y + 5, 2, 10, ink);
    p.box(x + 2, box.y + 10, 7, 5, ink);
    p.box(x + 2, box.y + 11, 6, 3, "#8f3a2a");
  }
}

/** Where the knob of the switch is: up before it is thrown, down after. */
export function leverKnob(x: number, deck: number, down: number) {
  const a = -2.25 + down * 1.5;
  return { x: x + Math.cos(a) * 11, y: deck - 19 + Math.sin(a) * 11 };
}
/** The switch that lights the sign, on its own short post. */
export function lever(p: Pixels, x: number, deck: number, down: number) {
  p.box(x - 1, deck - 14, 4, 14, ink);
  p.box(x, deck - 14, 1, 14, steel);
  block(p, x - 6, deck - 26, 14, 14, 1, ink);
  p.box(x - 5, deck - 25, 12, 12, steel);
  p.box(x - 5, deck - 25, 12, 1, rim);
  p.box(x - 1, deck - 23, 4, 8, ink);
  const knob = leverKnob(x, deck, down);
  p.line(x, deck - 20, knob.x, knob.y, ink, 3);
  p.line(x + 1, deck - 19, knob.x + 1, knob.y + 1, light);
  oval(p, round(knob.x) + 1, round(knob.y) + 1, 3, 3, ink);
  oval(p, round(knob.x) + 1, round(knob.y) + 1, 2, 2, down > 0.5 ? gold : red);
  if (down > 0.5) p.glow(knob.x + 1, knob.y + 1, 7, gold, 0.5);
}

// ---- The email box and its heap ----

/** How high the heap of letters stands at `x`. */
export function heapTop(x: number, right: number, peak: number) {
  const k = Math.max(0, Math.min(1, (right - x) / Math.max(40, right * 0.72)));
  return peak * (1 - (1 - k) ** 2.2);
}

export function emailHeap(p: Pixels, deck: number, right: number, box: Box, peak: number) {
  const random = dice(97);
  const row = (level: number, front = false) => {
    for (let x = -4; x < right + 4; x += 6 + random() * 3) {
      if (level * 5 >= heapTop(x, right, peak)) continue;
      const pale = random() < 0.5,
        y = deck - 4 - level * 5 - random() * 2;
      // The box's name stays readable: no letter lies over it.
      if (front && level > 1 && x > box.x - 4 && x < box.x + box.w + 4) continue;
      junk(p, x, y, pale);
    }
  };
  const levels = Math.ceil(peak / 5);
  // The letters behind the box, the box, then the letters in front of it.
  for (let level = levels; level > 2; level--) row(level);
  const { x, y, w, h } = box;
  p.box(x, y, w, h, ink);
  p.box(x + 1, y + 1, w - 2, h - 1, steel);
  p.box(x + 1, y + 1, w - 2, 2, rim);
  p.box(x + 1, y + 3, 3, h - 3, "#28456a");
  p.box(x + 5, y + 5, w - 10, 22, ink);
  type(p, x + round((w - 29) / 2), y + 8, "EMAIL", "#9fb4cb");
  // The mouth, forced open by what doesn't fit.
  p.box(x + 4, y - 10, w - 8, 11, ink);
  p.box(x + 4, y - 11, w - 8, 2, rim);
  for (let i = 0; i * 6 < w - 16; i++) junk(p, x + 9 + i * 6, y - 5 - (i % 3) * 4, i % 2 === 0);
  for (let level = 2; level >= 0; level--) row(level, true);
}

// ---- The ground ----

/** A stone quay with its top on `y`, `r` to each side of `x`. */
export function quay(p: Pixels, x: number, y: number, r: number, bottom: number) {
  const random = dice(round(x) + 982);
  const deep = "#050b21";
  oval(p, x, y, r, 6, deep);
  for (let row = y; row < bottom; row += 6) {
    const width = round(r - (row - y) * 0.36);
    for (let i = x - width; i < x + width; ) {
      const tile = round(6 + random() * 16);
      const w = Math.min(tile, x + width - i);
      p.box(i, row, w, 6, deep);
      p.box(i + 1, row, w - 1, 5, random() > 0.52 ? "#142a49" : "#10203c");
      p.box(i + 1, row, w - 1, 1, random() > 0.5 ? "#204563" : "#1a3857");
      if (random() > 0.72) p.box(i + 1, row + 1, w * 0.42, 1, "#406383");
      i += w;
    }
  }
  for (let j = 0; j < 3; j++) {
    p.box(x - r, y - 4 + 3 * j, 2 * r, 3, ["#4c7886", "#406383", "#13294c"][j]!);
    for (let i = 0; i < r * 0.33; i++)
      p.box(x - r + random() * r * 1.9, y - 4 + 3 * j, 4 + random() * 5, 1, j === 0 ? "#8fb39e" : "#192f53");
  }
  p.box(x - r, y + 4, 2 * r, 2, deep);
  for (let i = x - r; i < x + r; i += 17) p.box(i, y - 4, 1, 6, deep);
}

/** A harbor lamp on its post. Its light is drawn by `lampLight`. */
export function lamp(p: Pixels, x: number, deck: number, height: number) {
  p.box(x - 1, deck - height, 3, height, ink);
  p.box(x, deck - height, 1, height, steel);
  p.box(x - 3, deck - 3, 7, 3, ink);
  p.box(x - 9, deck - height, 10, 2, ink);
  block(p, x - 13, deck - height + 2, 9, 10, 1, ink);
  p.box(x - 12, deck - height + 3, 7, 7, "#3a2a35");
}
export function lampLight(p: Pixels, x: number, deck: number, height: number, t: number) {
  p.box(x - 12, deck - height + 3, 7, 7, "#ffcf7a");
  p.box(x - 11, deck - height + 4, 3, 3, light);
  p.glow(x - 9, deck - height + 7, 30, gold, 0.3 + 0.03 * Math.sin(t * 3));
}
