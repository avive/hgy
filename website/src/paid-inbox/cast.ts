// THE CAST OF THE PAID INBOX SCENE: Rae, who owns the inbox, and Sam, the
// stranger who writes to her. They are of the same make as the detectives
// of Atoshi's Treasure (docs-site/public/game/hunt.js): the head with its
// two lit eyes and earpieces, the coat, the boots. Their eyes and arms carry
// the story, so a pose names what the eyes do and where each hand is.

import { bitmap, round, type Pixels } from "../harbor/pixels.ts";
import { block, oval } from "./props.ts";

const deep = "#050b21",
  navy = "#13294c",
  steel = "#406383",
  gray = "#78a4bb",
  cream = "#fff9e5",
  gold = "#ffb556",
  sun = "#ffe584",
  orange = "#f47527";

export interface Look {
  coat: string;
  fold: string;
  metal: string;
  eyes: string;
  scarf: string;
  scarfFold: string;
  /** What is on the head: an antenna with a lamp, or a knitted cap. */
  hat: "antenna" | "cap";
  satchel: boolean;
}

export const RAE: Look = {
  coat: "#51e8c9",
  fold: "#187277",
  metal: "#395880",
  eyes: "#8dfff0",
  scarf: "#ffb556",
  scarfFold: "#c9622a",
  hat: "antenna",
  satchel: false,
};

export const SAM: Look = {
  coat: "#ef7642",
  fold: "#873228",
  metal: "#415c83",
  eyes: "#ffd76a",
  scarf: "#82b1c9",
  scarfFold: "#31557b",
  hat: "cap",
  satchel: true,
};

export type Eyes = "open" | "wide" | "happy" | "shut" | "worried" | "reading" | "content";

export interface Pose {
  /** The scene's seconds, for breath and blinking. */
  t: number;
  /** 1 looks right, -1 looks left. */
  facing: 1 | -1;
  scale: number;
  eyes: Eyes;
  /** How far the eyes look to the side, from -2 to 2. */
  glance?: number;
  /** A step in a walk, from -1 to 1. */
  stride?: number;
  /** Where the hand on the facing side is, in the figure's own pixels from
   *  its feet. Left out, the arm hangs. */
  near?: [number, number];
  /** The same for the other hand. */
  far?: [number, number];
  /** 1 when the figure sits on the ground with its legs out. */
  sit?: number;
  /** How far the head is pushed down. */
  dip?: number;
}

/** Where the hands and the top of the head ended up, in the scene's pixels. */
export interface Hands {
  near: { x: number; y: number };
  far: { x: number; y: number };
  top: number;
}

const SHEET = { w: 112, h: 112, x: 56, y: 98 };
let sheet: Pixels | undefined;

function eye(p: Pixels, x: number, kind: Eyes, color: string, inner: boolean) {
  switch (kind) {
    case "shut":
      p.box(x, -36, 6, 2, color);
      return;
    case "happy":
      p.box(x + 1, -41, 4, 2, color);
      p.box(x, -39, 2, 4, color);
      p.box(x + 4, -39, 2, 4, color);
      p.glow(x + 3, -38, 8, color, 0.3);
      return;
    case "content":
      p.box(x, -38, 6, 3, color);
      p.box(x + 1, -39, 4, 1, color);
      p.box(x + 1, -38, 2, 1, cream);
      return;
    case "wide":
      p.box(x - 1, -43, 7, 10, color);
      p.box(x, -42, 3, 6, cream);
      p.glow(x + 2, -38, 10, color, 0.34);
      return;
    case "worried":
      p.box(x, -40, 5, 7, color);
      p.box(x + 1, -39, 2, 4, cream);
      // The brow rises towards the middle of the face.
      p.line(inner ? x + 5 : x - 1, -45, inner ? x - 1 : x + 5, -43, gray);
      p.glow(x + 2, -37, 7, color, 0.22);
      return;
    case "reading":
      p.box(x, -39, 5, 6, color);
      p.box(x + 1, -37, 2, 3, cream);
      p.glow(x + 2, -36, 7, color, 0.24);
      return;
    default:
      p.box(x, -41, 5, 8, color);
      p.box(x + 1, -40, 2, 5, cream);
      p.glow(x + 2, -37, 7, color, 0.26);
  }
}

/** An arm from the shoulder to the hand. A long reach bends at the elbow,
 *  so that it stays an arm and doesn't become a pole. */
function arm(p: Pixels, from: [number, number], to: [number, number], width: number, sleeve: string, lift: number) {
  const dx = to[0] - from[0],
    dy = to[1] - from[1];
  const reach = Math.hypot(dx, dy);
  const bend = reach > 24 ? Math.min(11, 4 + (reach - 24) * 0.4) : 0;
  const elbow: [number, number] = [
    round(from[0] + dx / 2 - (dy / (reach || 1)) * bend),
    round(from[1] + dy / 2 + (dx / (reach || 1)) * bend),
  ];
  for (const [a, b] of [
    [from, elbow],
    [elbow, to],
  ] as const) {
    p.line(a[0], a[1], b[0], b[1], deep, width);
    p.line(a[0] + 1, a[1] + 1 + lift, b[0] + 1, b[1] + lift, sleeve, 4);
  }
}

function figure(p: Pixels, look: Look, pose: Pose, seed: number) {
  const c = p.c;
  const { coat, fold, metal } = look;
  const t = pose.t,
    sit = (pose.sit ?? 0) > 0.5,
    stride = pose.stride ?? 0;
  const breath = round(Math.sin(t * 2.5 + seed) * 1.3);
  const sway = round(2 * Math.sin(t * 1.72 + seed));
  const blink = pose.eyes === "open" && (t + seed * 0.47) % 3.73 < 0.16;
  const near = pose.near ?? [17, -20 + sway + breath + round(2 * stride)];
  const far = pose.far ?? [-18, -15];
  c.save();
  c.translate(SHEET.x, SHEET.y);
  oval(p, sit ? 5 : 0, 0, sit ? 25 : 20, 3, "#040a1c");
  if (sit) {
    // Both legs out in front, the boots up.
    p.box(-4, -9, 22, 8, deep);
    p.box(-3, -8, 20, 5, metal);
    p.box(-3, -4, 20, 2, navy);
    block(p, 15, -13, 9, 13, 1, deep);
    p.box(16, -12, 6, 10, steel);
    p.box(17, -11, 2, 3, gray);
  } else {
    for (const side of [-1, 1]) {
      c.save();
      c.translate(round(side * stride * 3), -round(Math.max(0, side * stride) * 3));
      p.box(side * 8 - 4, -11, 8, 9, metal);
      p.box(side * 8 - 4, -6, 8, 3, navy);
      block(p, side * 8 - 5, -5, 13, 6, 1, deep);
      p.box(side * 8 - 3, -4, 9, 2, steel);
      p.box(side * 8 + 3, -4, 3, 1, gray);
      c.restore();
    }
  }
  c.save();
  c.translate(0, sit ? 6 : 0);
  if (look.satchel) {
    block(p, -20, -29, 14, 20, 2, deep);
    p.box(-19, -26, 8, 14, "#6b3520");
    p.box(-18, -24, 7, 2, "#c27a4c");
    p.box(-17, -22, 2, 3, gold);
  }
  // The coat, its lapels, two buttons and a pocket square.
  block(p, -14, -30, 29, 24, 3, deep);
  block(p, -12, -28, 25, 21, 2, fold);
  p.box(-8, -26, 17, 19, coat);
  p.box(-1, -24, 6, 18, fold);
  p.box(4, -23, 4, 16, coat);
  for (let i = 0; i < 2; i++) p.box(1, -17 + i * 6, 2, 2, cream);
  p.line(-11, -27, 0, -16, deep, 2);
  p.line(11, -27, 3, -16, deep, 2);
  p.box(-7, -21, 5, 4, orange);
  p.box(-6, -20, 3, 2, sun);
  // The far arm, then the near one.
  arm(p, [-14, -25], [far[0], far[1]], 6, coat, -2);
  block(p, far[0] - 1, far[1], 8, 7, 2, deep);
  p.box(far[0] + 1, far[1] + 1, 5, 3, gray);
  arm(p, [10, -25], [near[0], near[1]], 7, coat, 0);
  p.box(near[0], near[1], 7, 7, deep);
  p.box(near[0] + 1, near[1], 5, 4, steel);
  p.box(-14, -28, 29, 5, look.scarfFold);
  p.box(-14, -28, 29, 2, look.scarf);
  // The scarf's end hangs over the far shoulder.
  p.box(-13, -25, 5, 8 + sway, look.scarfFold);
  p.box(-13, -25, 3, 7 + sway, look.scarf);
  c.save();
  c.translate(0, breath + (pose.dip ?? 0));
  // The head: a dark visor in a steel shell, with an earpiece on each side.
  block(p, -19, -51, 39, 26, 4, deep);
  block(p, -17, -49, 35, 23, 3, metal);
  block(p, -14, -47, 32, 19, 3, gray);
  block(p, -13, -46, 30, 17, 3, deep);
  p.box(-9, -45, 22, 1, steel);
  const glance = round(pose.glance ?? 0);
  for (const side of [-1, 1]) {
    const u = side * 18 - 2;
    block(p, u, -43, 6, 12, 1, deep);
    p.box(u + 1, -42, 4, 9, fold);
    p.box(u + 2, -41, 2, 6, coat);
    eye(p, side * 7 + glance, blink ? "shut" : pose.eyes, look.eyes, side < 0);
  }
  if (look.hat === "cap") {
    block(p, -17, -58, 33, 11, 3, deep);
    block(p, -15, -57, 29, 9, 2, look.scarfFold);
    p.box(-13, -55, 24, 2, look.scarf);
    for (let i = -12; i < 12; i += 4) p.box(i, -53, 2, 3, "#24405f");
    block(p, -20, -51, 39, 5, 1, deep);
    p.box(-19, -50, 37, 2, look.scarf);
    oval(p, -1, -60, 4, 3, deep);
    oval(p, -1, -61, 3, 2, cream);
  } else {
    p.box(-2, -62, 3, 13, steel);
    p.box(-2, -62, 1, 11, cream);
    oval(p, -1, -62, 4, 4, deep);
    oval(p, -1, -62, 3, 3, gold);
    p.box(-2, -64, 2, 2, sun);
    p.glow(-1, -62, 12, gold, 0.56 + 0.3 * Math.sin(t * 4));
  }
  c.restore();
  c.restore();
  c.restore();
  return { near, far };
}

/** Draws one figure with its feet on `x`, `y`, and says where its hands are. */
export function robot(p: Pixels, x: number, y: number, look: Look, pose: Pose): Hands {
  sheet ??= bitmap(SHEET.w, SHEET.h);
  sheet.c.clearRect(0, 0, SHEET.w, SHEET.h);
  const { near, far } = figure(sheet, look, pose, look.hat === "cap" ? 2.2 : 0);
  const { scale, facing } = pose;
  const c = p.c;
  // The whole figure lands on whole pixels, so an eye is never smeared.
  c.save();
  c.imageSmoothingEnabled = false;
  c.translate(round(x), round(y));
  c.scale(facing, 1);
  c.drawImage(
    sheet.c.canvas,
    -round(SHEET.x * scale),
    -round(SHEET.y * scale),
    round(SHEET.w * scale),
    round(SHEET.h * scale),
  );
  c.restore();
  const seat = (pose.sit ?? 0) > 0.5 ? 6 : 0;
  const at = (hand: [number, number]) => ({
    x: x + facing * (hand[0] + 3) * scale,
    y: y + (hand[1] + 3 + seat) * scale,
  });
  return { near: at(near), far: at(far), top: y + (seat - 66) * scale };
}
