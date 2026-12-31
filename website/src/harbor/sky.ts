import { bitmap, dice, gold, ice, ink, light, round, teal, type Pixels } from "./pixels.ts";

export type View = {
  w: number;
  h: number;
  shore: number;
  dock: number;
  terminal: number;
  moonX: number;
  moonY: number;
  mobile: boolean;
  copyEnd: number;
  compact: boolean;
  /** False for a scene that has no room for the satellite in its sky. */
  satellite?: boolean;
};
export function view(width: number, height: number, lastLine: number): View {
  const mobile = width <= 720,
    compact = width <= 1024;
  const unit = Math.max(
    width / 940,
    Math.min(
      width / (mobile ? 254 : compact ? 359 : 452),
      height / 241,
      (height - lastLine) / 93,
      mobile ? 2.55 : 4.4,
    ),
  );
  const w = round(width / unit),
    h = round(height / unit);
  const shore = h - (mobile ? 48 : 60);
  const copyEnd = round(lastLine / unit);
  return {
    w,
    h,
    shore,
    mobile,
    compact,
    copyEnd,
    dock: round(Math.min(66, Math.max(34, w * 0.123))),
    terminal: w - round(Math.min(71, Math.max(47, w * 0.135))),
    moonX: round(w * (mobile ? 0.16 : compact ? 0.082 : 0.117)),
    moonY: mobile ? round(42 / unit) : round(h * 0.22),
  };
}

export const moonRadius = (v: View) =>
  v.mobile ? 14 : round(Math.min(23, v.w * (v.compact ? 0.042 : 0.046)));

// Layered hand-cut craters and a lit limb. The four-level dither follows
// the terminator, so the disc reads as a moon at phone resolution.
function moon(p: Pixels, x: number, y: number, r: number) {
  const noise = dice(81);
  p.glow(x, y, r * 3.2, "#3db5cc", 0.35);
  const craters = [
    [-0.22, -0.62, 0.18],
    [0.16, -0.49, 0.12],
    [-0.5, -0.17, 0.23],
    [-0.35, -0.3, 0.14],
    [0.48, 0.03, 0.3],
    [-0.27, 0.39, 0.13],
    [-0.52, 0.51, 0.21],
    [0.12, 0.63, 0.12],
    [0.59, -0.47, 0.12],
  ];
  for (let i = -r; i <= r; i++)
    for (let j = -r; j <= r; j++) {
      const u = j / r,
        v = i / r,
        d = u * u + v * v;
      if (d > 1) continue;
      const z = Math.sqrt(1 - d);
      const shadow = 0.57 * z - 0.68 * u - 0.63 * v;
      const bayer = ((j & 1) + ((i & 1) ^ (j & 1)) * 2 - 1.5) * 0.048;
      let l = shadow + bayer;
      for (const [a, b, size] of craters as Array<[number, number, number]>) {
        const f = (u - a) ** 2 + (v - b) ** 2;
        if (f < size * size) l -= 0.26;
        else if (f < size * size * 1.5 && v > b) l += 0.13;
      }
      const c =
        l > 0.8
          ? "#fff8cf"
          : l > 0.6
            ? "#ffda92"
            : l > 0.36
              ? "#ffad61"
              : l > 0.18
                ? "#ee7950"
                : l > 0
                  ? "#994f50"
                  : d > 0.94
                    ? "#b87964"
                    : l > -0.12
                      ? "#414060"
                      : "#192c50";
      p.box(x + j, y + i, 1, 1, noise() < 0.02 && l > 0.55 ? "#ffab5c" : c);
    }
  p.glow(x - r * 0.5, y - r * 0.5, r * 1.9, "#ff7c32", 0.16);
}

function towers(p: Pixels, v: View) {
  const { w, shore: y } = v,
    random = dice(1414);
  for (let layer = 0; layer < 3; layer++) {
    const color = ["#1a6b88", "#115071", "#0b2c50"][layer]!;
    const edge = ["#4dbbb6", "#34a4ae", "#226185"][layer]!;
    const shadow = ["#205c80", "#113e63", "#0d2041"][layer]!;
    let x = -20;
    while (x < w) {
      const b = round(3 + random() * (5 + layer * 4));
      const a = Math.abs(0.5 - x / w);
      const h = Math.min(
        Math.max(6, y - v.copyEnd - 17),
        round(2 + random() * (9 + 7 * layer + 56 * a) * (layer === 2 ? 0.66 : 1) + a * 12),
      );
      const top = y - h;
      const side = round(b * 0.35);
      p.box(x, top, b, h, color);
      p.box(x, top, side, h, shadow);
      p.box(x + side, top, b - side, 1, edge);
      if (random() < 0.46) {
        p.box(x + 1, top - 2, b - 2, 2, color);
        const n = round(random() * 10 + 2);
        p.box(x + 2, top - n, 1, n, color);
        if (random() < 0.5) p.box(x + 2, top - n, 1, 1, random() > 0.5 ? gold : ice);
      }
      const hue = random() < 0.23 ? gold : ice;
      for (let row = top + 2; row < y - 1; row += 2)
        for (let j = 1 + side; j < b - 1; j += 2) {
          if (random() > 0.35) continue;
          const hot = random() < 0.19;
          p.box(x + j, row, 1, 1, hot ? hue : edge);
        }
      if (random() < 0.28) p.box(x + b - 1, top + 2, 1, h / 2, random() < 0.2 ? gold : teal);
      x += b + round(random() * 3) - 1;
    }
  }
  p.box(0, y - 1, w, 2, ink);
  for (let x = 0; x < w; x += round(2 + random() * 5)) {
    const hue = random() > 0.38 ? "#52c3be" : "#ffb756";
    p.box(x, y - 1, random() * 3, 1, hue);
    if (random() > 0.6) p.glow(x, y, 8, hue, 0.27);
  }
}

export function sky(v: View) {
  const { w, h, shore, moonX, moonY, mobile } = v,
    p = bitmap(w, h);
  const random = dice(450);
  const gradient = p.c.createLinearGradient(0, 0, 0, shore);
  for (const [k, color] of [
    [0, "#030920"],
    [0.43, "#091738"],
    [0.69, "#10355b"],
    [0.86, "#146787"],
    [1, "#37b6b1"],
  ] as const)
    gradient.addColorStop(k, color);
  p.c.fillStyle = gradient;
  p.c.fillRect(0, 0, w, shore);
  // A sparse dust lane, with a clear central reading area.
  for (let i = 0; i < w * shore * 0.016; i++) {
    const x = random() * w,
      y = random() * shore;
    const a = Math.abs(0.5 - x / w);
    if (a < (mobile ? 0.49 : v.compact ? 0.4 : 0.343) && y > (mobile ? moonY + 16 : 5) && y < v.copyEnd + 2)
      continue;
    const r = random();
    const c = r < 0.06 ? "#fff4c4" : r < 0.25 ? "#70a8c4" : r < 0.56 ? "#1e4972" : "#163455";
    p.box(x, y, 1, 1, c);
    if (r < 0.016) {
      p.box(x - 1, y, 3, 1, c);
      p.box(x, y - 1, 1, 3, c);
      p.glow(x, y, 4, ice, 0.3);
    }
  }
  moon(p, moonX, moonY, moonRadius(v));
  // Long, ragged cloud decks bank over each coast.
  for (let i = 0; i < 42; i++) {
    const x = (i % 2 ? 1 : 0) * w + (i % 2 ? -1 : 1) * random() * w * 0.165;
    const y = shore - 22 - random() * (mobile ? 53 : 80);
    const a = 12 + random() * 54;
    const b = 2 + random() * 8;
    p.c.globalAlpha = 0.15 + random() * 0.38;
    for (let j = 0; j < 14; j++) {
      const t = random() * 2 - 1;
      const height = 1 + round((1 - t * t) * b * random());
      p.box(x + t * a * 0.42, y - height, a * 0.29, height, "#27799a");
      p.box(x + t * a * 0.42, y - height, a * 0.18, 1, "#41aac2");
    }
    p.box(x - a * 0.5, y + 2, a * 0.85, 1, "#358aa4");
  }
  p.c.globalAlpha = 1;
  // Stacked mountains break into little dithered facets along the waterline.
  for (let k = 0; k < 2; k++) {
    const span = 14 + k * 10;
    let a = 0,
      b = 0;
    for (let x = 0; x < w; x++) {
      if (x % span === 0) {
        a = b;
        b = random() * 19 + Math.abs(x / w - 0.5) * 55 + 3;
      }
      const f = (x % span) / span;
      const height = round(a + (b - a) * f + 2 * Math.sin(x * 0.45) + random() * 2) - k * 5;
      if (height > 0) p.box(x, shore - height, 1, height, k ? "#135172" : "#237c90");
    }
  }
  towers(p, v);
  return p.c.canvas;
}

export function stars(p: Pixels, v: View, time: number) {
  const rnd = dice(64);
  for (let i = 0; i < 35; i++) {
    const x = (i % 2 ? v.w : 0) + (i % 2 ? -1 : 1) * rnd() * v.w * (v.compact ? 0.119 : 0.157),
      y = rnd() * (v.shore - 48);
    if ((v.mobile && y > v.moonY + 16 && y < v.copyEnd) || Math.hypot(x - v.moonX, y - v.moonY) < 25)
      continue;
    const phase = Math.sin(time * (0.8 + rnd() * 1.4) + i * 54);
    if (phase < 0) continue;
    p.c.globalAlpha = phase;
    if (phase > 0.96) {
      p.box(x - 1, y, 3, 1, "#72b1c5");
      p.box(x, y - 2, 1, 5, "#72b1c5");
    }
    p.box(x, y, 1, 1, light);
  }
  p.c.globalAlpha = 1;
  if (v.satellite === false) return;
  // A little courier satellite with checkerboard cells and a receiving dish.
  const side = v.mobile ? 47 : round(v.w * (v.compact ? 0.083 : 0.117));
  const x = v.w - side - Math.round(13 * Math.sin(time * 0.13)),
    y = Math.round((v.mobile ? v.moonY : v.h * 0.178) + 5 * Math.sin(time * 0.58));
  p.stamp(
    x - 12,
    y - 6,
    [
      "                   bbb  ",
      "                bbbetrb ",
      "               bretbreb ",
      "           w   bettbbb  ",
      "       w   eebb bbb     ",
      "        w wkoppb        ",
      "        kwooope         ",
      "       bbboyyk  w       ",
      "    bbbtbeppk    w      ",
      "  bbetrbb  w            ",
      "  betebb                ",
      "  bbb                   ",
    ],
    {
      e: "#549aca",
      t: ice,
      b: "#2c5986",
      r: "#21568a",
      w: light,
      k: ink,
      y: gold,
      o: "#ff9548",
      p: "#b35338",
    },
  );
  if (Math.sin(time * 4) > 0.55) {
    p.box(x - 5, y - 2, 1, 1, light);
    p.glow(x - 5, y - 2, 6, gold, 0.6);
  }
  const tick = (time + 1) % 11;
  if (tick < 1 && !v.mobile) {
    const x = v.w * (0.97 - 0.107 * tick),
      y = v.shore * (0.1 + 0.32 * tick);
    for (let i = 0; i < 23; i++) {
      p.c.globalAlpha = (1 - i / 23) * Math.sin(tick * Math.PI);
      p.box(x + i, y - (i * 0.32 * v.shore) / (0.22 * v.w), 1, 1, ice);
    }
    p.c.globalAlpha = 1;
  }
}
