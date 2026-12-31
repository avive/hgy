import { earth } from "@/retro/earth.ts";
import { colors } from "@/retro/screen.ts";
import { bitmap, dice, dots, gold, ice, ink, light, navy, red, round, teal, type Pixels } from "./pixels.ts";
import type { View } from "./sky.ts";

const steel = "#315075",
  rim = "#6397a9",
  dark = "#060d1a",
  copper = "#ae593b";
export function type(p: Pixels, x: number, y: number, str: string, color: string, scale = 1) {
  for (const ch of str) {
    for (let i = 0; i < 7; i++)
      for (let j = 0; j < 5; j++) {
        if (dots(ch, j, i)) p.box(x + j * scale, y + i * scale, scale, scale, color);
      }
    x += 6 * scale;
  }
}

function pier(p: Pixels, v: View, right: boolean) {
  const { h, w, mobile } = v;
  const random = dice(right ? 611 : 244);
  const off = right ? v.terminal : v.dock;
  const width = right ? w - off + (mobile ? 40 : 55) : off + (mobile ? 35 : 54);
  const y = h - (right ? 18 : 26);
  p.c.save();
  if (right) {
    p.c.translate(w, 0);
    p.c.scale(-1, 1);
  }
  p.box(0, y, width, h - y, ink);
  for (let i = 0; i < width - 2; i += 11) {
    const height = round(random() * (right ? 7 : 20));
    p.box(i, y - height + 4, 11, height + 24, ink);
    p.box(i, y - height + 4, 10, 1, steel);
    for (let j = 0; j < 3; j++) p.box(i + j * 3, y - height + 7, 2, 4, random() > 0.5 ? navy : copper);
  }
  p.box(0, y, width, 2, rim);
  p.box(0, y + 2, width, 3, navy);
  p.box(0, y + 5, width + 4, 1, steel);
  for (let i = 0; i < width - 2; i += 8) {
    p.line(i, y + 7, i + 9, y + 16, navy, 2);
    p.line(i + 8, y + 7, i, y + 15, navy);
    p.box(i, y + 3, 1, 1, random() > 0.62 ? gold : teal);
  }
  p.box(width - 4, y + 1, 6, h - y, navy);
  p.box(width - 1, y + 1, 2, h - y, steel);
  p.box(width - 1, y, 3, 2, gold);
  for (let x = width - 29; x <= width - 4; x += 5) p.box(x, y - 7, 1, 7, ink);
  p.box(width - 29, y - 7, 26, 1, ink);
  p.c.restore();
}

function transmitter(p: Pixels, v: View) {
  const x = v.dock - 9,
    y = v.h - 61;
  const ax = x - 17,
    ay = y - (v.mobile ? 48 : 75);
  // The two sides of an open truss tower.
  for (const s of [-1, 1]) {
    p.line(ax, ay, ax + 9 * s, y + 24, ink, 2);
    p.line(ax + 1, ay + 9, ax + 1 + 7 * s, y + 23, steel);
    for (let j = 1; j <= 9; j++) {
      const ht = (y + 23 - ay) / 10;
      p.line(ax + s * (j - 1), ay + ht * j, ax - s * j, ay + ht * (j + 1), navy);
      p.box(ax - j, ay + ht * j, 2 * j + 1, 1, ink);
    }
  }
  p.box(ax - 2, ay, 5, 3, ink);
  p.box(ax - 1, ay - 6, 2, 7, ink);
  for (let k = 1; k < 4; k++) p.box(ax - 4, ay + 4 * k, 10, 1, k === 1 ? steel : ink);
  p.wire(-2, ay + 7, ax, ay + 12, 9, ink);
  p.wire(-2, ay + 13, ax, ay + 12, 12, ink);
  p.wire(ax, ay + 12, x + 34, y + 8, 23, navy);
  p.wire(ax, ay + 12, x + 42, y + 10, 12, ink);
  p.wire(ax, ay + 12, x + 39, y + 10, 14, ink);
  for (let i = 0; i <= 5; i++) {
    const a = (i + 1) / 8;
    p.box(ax + a * 56, ay + 12 + (y + 10 - ay - 12) * a + 14 * 4 * a * (1 - a) + 1, 1, 1, gold);
  }
  // Stepped Art Deco radio house.
  p.box(x - 44, y + 8, 90, 26, dark);
  p.box(x - 37, y - 3, 59, 36, navy);
  p.box(x - 21, y - 4, 39, 38, ink);
  p.box(x - 33, y - 4, 57, 2, rim);
  p.box(x - 33, y - 2, 58, 2, steel);
  for (let i = 0; i < 4; i++) p.box(x - 35 + i * 3, y + 2, 1, 30, steel);
  p.box(x + 21, y + 4, 24, 29, navy);
  p.box(x + 21, y + 4, 24, 2, steel);
  for (let i = 0; i < 5; i++) {
    p.box(x + 26 + i * 3, y + 9, 2, 8, ink);
    p.box(x + 26 + i * 3, y + 10, 2, 5, i === 1 ? copper : gold);
    p.box(x + 26 + i * 3, y + 10, 2, 2, i === 1 ? copper : light);
  }
  p.glow(x + 34, y + 13, 14, gold, 0.27);
  for (let i = 0; i < 3; i++) {
    p.box(x - 21, y + 22 + 4 * i, 39, 2, navy);
    p.box(x - 19, y + 22 + 4 * i, 35, 1, steel);
  }
  p.box(x - 23, y - 1, 45, 22, steel);
  p.box(x - 22, y, 43, 20, "#381e2a");
  p.box(x - 21, y + 1, 41, 18, "#180e20");
  type(p, x - 16, y + 4, "BBS", copper, 2);
  type(p, x - 16, y + 3, "BBS", "#ffc051", 2);
  p.glow(x, y + 10, 25, "#ff550e", 0.35);
  // Dish angled to the right, with feed, diagonal ribs and a lit rim.
  const cx = x + 12,
    cy = y - 22;
  p.box(cx - 3, cy + 7, 9, 11, ink);
  p.box(cx + 2, cy + 6, 2, 12, steel);
  p.line(cx - 8, cy + 17, cx + 1, cy + 5, ink, 2);
  for (let i = -19; i <= 19; i++) {
    const r = Math.sqrt(1 - (i * i) / 361);
    p.line(cx + i, cy + i * 0.6 - r * 6, cx + i, cy + i * 0.6 + 12 * r, i < 0 ? navy : steel);
    p.line(cx + i, cy + i * 0.6 - r * 6, cx + i, cy + i * 0.6 + 5 * r, rim);
    p.box(cx + i, cy + i * 0.6 - r * 6, 1, 1, ice);
    p.box(cx + i, cy + i * 0.6 + 5 * r, 1, 1, teal);
  }
  p.line(cx - 16, cy - 8, cx + 9, cy - 16, ink);
  p.line(cx + 15, cy + 10, cx + 9, cy - 16, navy);
  p.line(cx, cy, cx + 9, cy - 16, light, 2);
  p.box(cx + 7, cy - 17, 5, 3, ink);
  p.box(cx + 9, cy - 18, 3, 2, gold);
  p.wire(x - 72, y - 9, x - 20, y + 20, 8, ink);
  p.wire(x - 72, y - 6, x - 20, y + 20, 13, ink);
}

function computer(p: Pixels, v: View) {
  const x = v.terminal,
    y = v.h - 62,
    w = v.w;
  // Elevated cables run behind the case.
  for (let i = 0; i < 3; i++) p.wire(x - 26, y - 8, w, y - 49 - i * 5, 19 + i * 6, ink);
  p.box(w - 10, y - 63, 3, 70, ink);
  for (let j = 0; j < 3; j++) p.box(w - 17, y - 56 + j * 6, 18, 2, ink);
  // A sloped, injection-moulded case, disk drive and a real row of key caps.
  const front = "#e9c892",
    edge = "#fff2c8",
    shade = "#99795e",
    lip = "#ba936c";
  p.box(x - 37, y - 31, 80, 60, ink);
  p.box(x - 41, y - 27, 80, 54, ink);
  p.box(x + 32, y - 29, 11, 52, shade);
  for (let i = 0; i < 8; i++) p.box(x + 38, y - 22 + 3 * i, 4, 1, ink);
  p.box(x - 36, y - 30, 72, 59, front);
  p.box(x - 39, y - 28, 77, 54, front);
  p.box(x - 38, y - 28, 1, 53, edge);
  p.box(x - 36, y - 30, 72, 2, edge);
  p.box(x - 39, y + 24, 77, 3, lip);
  p.box(x - 36, y + 27, 72, 1, shade);
  p.box(x - 35, y - 26, 70, 46, shade);
  p.box(x - 34, y - 25, 68, 46, lip);
  p.box(x - 34, y - 23, 68, 40, dark);
  p.box(x - 31, y - 25, 62, 44, dark);
  p.box(x - 32, y - 24, 64, 42, dark);
  p.box(x - 32, y + 19, 63, 1, edge);
  // Warm power LED and printer-like slots.
  p.box(x + 26, y + 21, 6, 2, shade);
  p.box(x + 28, y + 21, 3, 2, "#e95624");
  p.box(x - 33, y + 21, 9, 2, shade);
  for (let j = 0; j < 3; j++) p.box(x - 33 + j * 2, y + 21, 2, 2, [red, gold, teal][j]!);
  for (let j = 0; j < 7; j++) p.box(x + 4 + j * 2, y + 21, 1, 2, shade);
  p.box(x - 35, y + 28, 75, 5, ink);
  p.box(x - 38, y + 30, 84, 11, shade);
  p.box(x - 39, y + 31, 79, 10, front);
  p.box(x - 39, y + 31, 79, 1, edge);
  p.box(x + 4, y + 33, 31, 6, lip);
  p.box(x + 5, y + 34, 29, 3, ink);
  p.box(x + 14, y + 34, 9, 2, steel);
  for (let j = 0; j < 14; j++) p.box(x - 35 + j * 2, y + 33, 1, 5, shade);
  for (let j = 0; j < 5; j++) {
    const sx = x - 48 - j,
      sy = y + 42 + j * 3;
    p.box(sx, sy, 80 + j * 2, 3, lip);
    for (let i = 0; i < 15; i++) {
      p.box(sx + 3 + i * 5, sy, 4, 3, dark);
      p.box(sx + 3 + i * 5, sy, 4, 1, i === 14 && j === 2 ? gold : steel);
    }
  }
  p.box(x - 26, y + 54, 31, 2, steel);
  p.box(x - 52, y + 57, 88, 3, front);
  p.box(x - 52, y + 60, 88, 2, shade);
  p.wire(x + 44, y + 34, w + 1, y + 13, 19, ink);
  p.wire(x + 45, y + 35, w + 1, y + 17, 23, ink);
  // A tiny agent with telescoping antenna perched on the display.
  p.box(x + 12, y - 33, 6, 3, navy);
  p.box(x + 24, y - 33, 6, 3, navy);
  p.box(x + 20, y - 54, 1, 9, ice);
  p.box(x + 9, y - 47, 24, 13, steel);
  p.box(x + 11, y - 49, 20, 16, rim);
  p.box(x + 11, y - 49, 20, 1, ice);
  p.box(x + 12, y - 46, 18, 11, dark);
  p.box(x + 7, y - 44, 3, 7, teal);
  p.box(x + 32, y - 44, 3, 7, teal);
}

export function docks(v: View) {
  const p = bitmap(v.w, v.h);
  pier(p, v, false);
  pier(p, v, true);
  transmitter(p, v);
  computer(p, v);
  return p.c.canvas;
}

const palette: Record<string, string> = { w: light, m: ice };

// The screen shows the Earth, one turn in 12 seconds, 3 degrees at a time.
// The scene starts at 0.65 seconds, so its still faces the Americas.
const drawEarth = earth({ x: 0, y: 0, rx: 19, ry: 19, tilt: 14, calls: { gap: 3, lamp: 2 } });
function globe(p: Pixels, x: number, y: number, t: number) {
  drawEarth(-57 - 3 * Math.floor(t * 10), (i, j, colour) => p.box(x + i, y + j, 1, 1, colors[colour]!));
}
export function broadcast(p: Pixels, v: View, t: number, boost: number, look: number) {
  const x = v.terminal,
    y = v.h - 62;
  const cx = v.dock + 13,
    cy = v.h - 101;
  const blink = t % 3.7 > 3.52;
  for (const s of [14, 23]) p.box(x + s + round(look * 2), y - 44 + (blink ? 3 : 0), 3, blink ? 1 : 6, ice);
  p.glow(x + 21, y - 40, 12, teal, 0.25);
  p.box(x + 19, y - 56, 3, 3, gold);
  p.glow(x + 20, y - 55, 6, gold, 0.55 + 0.4 * Math.sin(t * 4));
  const ax = v.dock - 26,
    ay = v.h - 67 - (v.mobile ? 48 : 75);
  p.box(ax - 1, ay, 3, 2, red);
  p.glow(ax, ay, 7, red, 0.5 + 0.49 * Math.cos(t * 4));
  for (let j = 0; j < 3; j++) {
    const r = 5 + ((t * 7 + 6 * j) % 18);
    p.c.globalAlpha = Math.min(1, (23 - r) / 10);
    for (let a = -1.46; a < -0.44; a += 0.04) p.box(cx + Math.cos(a) * r, cy + Math.sin(a) * r, 1, 1, ice);
  }
  p.c.globalAlpha = 1;
  p.glow(cx, cy, 6, teal, 0.5);
  // The big machine idles on the login art. A short transfer replaces the logo.
  const u = t % 21;
  const line = boost > 0 ? "COPIED" : u < 12 ? "" : u < 14 ? "B/LOCAL" : u < 16 ? "REPLY" : "INBOX";
  if (u >= 18 && boost === 0) {
    type(p, x - 28, y - 18, "[B]OARDS", ice);
    type(p, x - 28, y - 8, "[A]GENTS", light);
    type(p, x - 28, y + 2, "[L]ATEST", gold);
    p.box(x - 28, y - 19 + 10 * Math.floor(u - 18), 17, 9, "#ffffff35");
  } else if (!line) {
    globe(p, x, y - 3, t);
    p.glow(x, y - 1, 26, teal, 0.11);
  } else {
    const phase = boost > 0 ? 1 : u % 2;
    const label = line.slice(0, Math.min(line.length, 1 + Math.floor(phase * 12)));
    type(p, x - 22, y - 19, "]" + label, ice);
    if (phase < 0.75 || Math.floor(t * 2) % 2 === 0) p.box(x - 16 + label.length * 6, y - 19, 5, 7, light);
    p.stamp(
      x - 15,
      y - 6,
      [
        "mmmmmmmmmmmmmmm",
        "mww.........wwm",
        "m..ww.....ww..m",
        "m....ww.ww....m",
        "m......w......m",
        "m.............m",
        "m.............m",
        "mmmmmmmmmmmmmmm",
      ],
      palette,
      2,
    );
    p.glow(x, y, 21, ice, 0.2);
  }
  for (let j = -22; j < 19; j += 2) p.box(x - 31, y + j, 62, 1, "#0000001c");
  p.box(x - 32, y - 23 + round((t * 7) % 40), 64, 1, "#8affdf24");
  if (Math.sin(t * 9) > 0.5) p.box(x + 37, y + 35, 2, 2, red);
}
