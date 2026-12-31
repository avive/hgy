// THE PAID INBOX SCENE: one paid message, told in thirteen seconds on a night
// pier in the home page's harbor. Rae climbs out of her email, lights her
// sign, and Sam's letter arrives locked. When she approves in her own wallet,
// the coin flies from his wallet into hers and the letter opens. Then she
// answers.
//
// Two rules decide what is drawn. There is one solid coin, and it is in
// Sam's wallet, in the air or in Rae's wallet: the letter carries only a
// hollow seal, because an attached payment isn't money yet. And hg isn't in
// the picture, because it never holds the money.

import { type } from "../harbor/docks.ts";
import { bitmap, dice, gold, ice, ink, light, red, round, teal, type Pixels } from "../harbor/pixels.ts";
import type { Scene } from "../harbor/signal.ts";
import { moonRadius, type View } from "../harbor/sky.ts";
import { RAE, SAM, robot, type Eyes, type Pose } from "./cast.ts";
import {
  along,
  coin,
  ease,
  emailHeap,
  envelope,
  flag,
  glide,
  goldBox,
  junk,
  lamp,
  lampLight,
  letter,
  lever,
  leverKnob,
  padlock,
  quay,
  RAES_LEATHER,
  SAMS_LEATHER,
  seal,
  signBoard,
  signLights,
  smallSeal,
  spark,
  veil,
  walletBack,
  walletFront,
  walletPanel,
  type Box,
  type Letter,
  type Sign,
} from "./props.ts";

/** The loop's length in seconds. */
export const LOOP = 13;
/** The second a visitor sees who turned motion off: the coin in the air. */
export const STILL = 7.13;
/** The four steps of the story: where each starts, and the second that
 *  shows it best as a still. */
export const STEPS = [
  { from: 0, still: 2.55 },
  { from: 2.6, still: 5 },
  { from: 5.4, still: STILL },
  { from: 7.5, still: 10.4 },
] as const;
const within = (seconds: number) => ((seconds % LOOP) + LOOP) % LOOP;
/** Which of the four steps plays at `seconds`. */
export function stepAt(seconds: number): number {
  const t = within(seconds);
  return t < STEPS[1].from ? 0 : t < STEPS[2].from ? 1 : t < STEPS[3].from ? 2 : 3;
}

// ---- Where everything stands ----

interface Stage {
  wide: boolean;
  scale: number;
  deck: number;
  heap: { right: number; peak: number; box: Box } | null;
  buried: number;
  rae: number;
  lever: number;
  sign: Sign;
  box: Box;
  letter: Letter;
  panel: Box;
  /** Where Rae's pier ends and Sam's begins. */
  edge: number;
  shore: number;
  sam: number;
  /** Sam's raised hand, in his own pixels: where he holds a letter up. */
  reach: [number, number];
  lamp: number;
}

/** `shift` moves the action off the middle, and `wall` is how much stone
 *  shows under the pier's deck. */
function stageOf(v: View, shift: number, wall: number): Stage {
  const wide = !v.mobile;
  const deck = v.h - wall;
  const cx = round(v.w / 2) + shift;
  if (wide) {
    const right = cx - 140,
      rae = cx - 106,
      post = cx + 74;
    return {
      wide,
      scale: 1.1,
      deck,
      heap:
        right > 44
          ? { right, peak: 54, box: { x: Math.max(5, round(right * 0.3) - 23), y: deck - 40, w: 46, h: 40 } }
          : null,
      buried: right - 8,
      rae,
      lever: rae + 35,
      sign: { x: post - 66, y: deck - 98, w: 132, h: 34, address: ["HYPERGROUND.NET/@RAE"], price: "FROM $10", post },
      box: { x: post - 17, y: deck - 46, w: 34, h: 22 },
      letter: { x: cx - 42, y: deck - 62, w: 48, h: 32 },
      panel: { x: rae - 22, y: deck - 99, w: 74, h: 32 },
      edge: cx + 100,
      shore: cx + 140,
      sam: cx + 171,
      reach: [33, -42],
      // The lamp stands behind Sam where the pier is long enough for it.
      lamp: cx + 214 < v.w - 6 ? cx + 214 : v.w + 40,
    };
  }
  const right = cx - 60,
    rae = cx - 44,
    post = cx + 30;
  return {
    wide,
    scale: 0.8,
    deck,
    heap: { right, peak: 40, box: { x: Math.max(-3, round(right * 0.25) - 18), y: deck - 32, w: 36, h: 32 } },
    buried: right + 6,
    rae,
    lever: rae + 27,
    sign: { x: post - 52, y: deck - 148, w: 104, h: 44, address: ["HYPERGROUND.NET", "/@RAE"], price: "FROM $10", post },
    box: { x: post - 15, y: deck - 40, w: 30, h: 20 },
    letter: { x: cx - 27, y: deck - 54, w: 40, h: 28 },
    panel: { x: rae - 22, y: deck - 98, w: 74, h: 32 },
    edge: cx + 52,
    shore: cx + 68,
    sam: cx + 84,
    reach: [31, -50],
    lamp: cx + 124,
  };
}

/** Where words lie over the sky of a scene, from its top left corner. */
interface Words {
  right: number;
  bottom: number;
}

/** The sky behind the words, darker, so that no star shines through a
 *  letter. It is part of the ground's picture, under everything that moves:
 *  a wallet's panel that opens beside the words stays as bright as it is. */
function nightBehind(p: Pixels, words: Words) {
  const side = 50,
    foot = round(words.bottom * 0.28) + 12;
  for (let y = 0; y < words.bottom + 12; y++) {
    const down = Math.min(1, (words.bottom + 12 - y) / foot);
    for (let x = 0; x < words.right + side; x++) {
      p.c.globalAlpha = 0.9 * down * Math.min(1, (words.right + side - x) / side);
      p.box(x, y, 1, 1, "#050b21");
    }
  }
  p.c.globalAlpha = 1;
}

function ground(v: View, stage: Stage, words?: Words) {
  const p = bitmap(v.w, v.h),
    top = stage.deck + 3;
  if (words) nightBehind(p, words);
  quay(p, round(stage.edge / 2) - 20, top, round(stage.edge / 2) + 20, v.h);
  quay(p, round((stage.shore + v.w) / 2) + 20, top, round((v.w - stage.shore) / 2) + 20, v.h);
  lamp(p, stage.lamp, stage.deck, 62);
  if (stage.heap) emailHeap(p, stage.deck, stage.heap.right, stage.heap.box, stage.heap.peak);
  p.wire(stage.lever + 2, stage.deck - 1, stage.sign.post - 3, stage.deck - 1, 0.5, "#1b3350");
  signBoard(p, stage.sign, stage.deck);
  goldBox(p, stage.box);
  return p.c.canvas;
}

// ---- The loop ----

const lerp = (a: number, b: number, k: number) => a + (b - a) * k;
/** When Rae throws the switch that lights her sign. */
const PULL = { from: 1.95, to: 2.1 };
/** A path through the air between two points. `top` is its highest point. */
function arc(from: { x: number; y: number }, to: { x: number; y: number }, top: number) {
  const rise = Math.max(4, (from.y + to.y) / 2 - top);
  return (k: number) => ({
    x: lerp(from.x, to.x, k),
    y: lerp(from.y, to.y, k) - 4 * rise * k * (1 - k),
  });
}
function dotted(p: Pixels, path: (k: number) => { x: number; y: number }, color: string) {
  for (let i = 1; i < 40; i += 2) {
    const { x, y } = path(i / 40);
    p.box(x, y, 1, 1, color);
  }
}

/** A name over a head, with a mark that points at it. */
function nameTag(p: Pixels, x: number, y: number, name: string, color: string) {
  const w = name.length * 6 - 1;
  // A dark plate, because the town's lit windows stand right behind it.
  veil(p, round(x - w / 2) - 2, round(y) - 2, w + 4, 11, 0.62);
  type(p, round(x - w / 2), round(y), name, color);
  p.box(round(x) - 2, round(y) + 9, 5, 1, color);
  p.box(round(x) - 1, round(y) + 10, 3, 1, color);
  p.box(round(x), round(y) + 11, 1, 1, color);
}

/** Where Rae is at `t`, and what her eyes and hands do. */
function raeAt(t: number, time: number, stage: Stage) {
  const { deck, scale: s } = stage;
  const out = stage.buried + 22 * s;
  const pose: Pose = { t: time, facing: 1, scale: s, eyes: "open", glance: 2 };
  let x = stage.rae,
    y = deck;
  /** A point of the scene as a place for a hand, in the figure's own pixels. */
  const hand = (point: { x: number; y: number }): [number, number] => [(point.x - x) / s - 3, (point.y - y) / s - 3];
  // Her hand stays under the button's edge, where it can be seen.
  const button = {
    x: stage.panel.x + stage.panel.w / 2 + 6,
    y: stage.panel.y + stage.panel.h + 1,
  };
  /** Where she holds her wallet. */
  const chest: [number, number] = [18, -17];
  if (t < 0.5) {
    // Buried: the last letter lands at 0.3.
    x = stage.buried;
    pose.eyes = t > 0.3 ? "shut" : "worried";
    pose.glance = Math.sin(time * 9) * 2;
    pose.dip = t > 0.3 ? 2 : 0;
  } else if (t < 1.2) {
    // She climbs out, both arms up.
    const k = along(t, 0.5, 1.2);
    x = lerp(stage.buried, out, ease(k));
    y = deck - 16 * Math.sin(Math.PI * k);
    pose.eyes = "wide";
    pose.near = [22, -48 + 6 * Math.sin(time * 20)];
    pose.far = [-24, -46 - 6 * Math.sin(time * 20)];
  } else if (t < 1.9) {
    const k = along(t, 1.2, 1.85);
    x = lerp(out, stage.rae, k);
    pose.stride = k < 1 ? Math.sin(k * Math.PI * 3) : 0;
  } else if (t < 2.35) {
    // She throws the switch.
    pose.near = hand(leverKnob(stage.lever, deck, along(t, PULL.from, PULL.to)));
    pose.eyes = t > PULL.to ? "happy" : "open";
  } else if (t < 4.4) {
    pose.eyes = t < 2.9 ? "happy" : "open";
  } else if (t < 5.4) {
    // The letter stands in front of her.
    pose.eyes = "wide";
    pose.glance = 1;
  } else if (t < 6.6) {
    // Her wallet at her chest, her other hand on the button.
    const k = glide(along(t, 5.45, 5.7));
    pose.far = chest;
    pose.near = hand({ x: lerp(x + 20 * s, button.x, k), y: lerp(deck - 17 * s, button.y, k) });
    pose.glance = 1;
  } else if (t < 7.45) {
    // She watches the coin come.
    pose.far = chest;
    pose.eyes = "wide";
    pose.glance = 2 - 2 * along(t, 6.6, 7.45);
  } else if (t < 7.9) {
    pose.far = chest;
    pose.eyes = "happy";
  } else if (t < 8.4) {
    // She reads.
    pose.far = chest;
    pose.eyes = "reading";
    pose.glance = 1 + Math.sin((t - 7.9) * 12) * 1.4;
  } else if (t < 9.2) {
    // She writes: one hand holds the sheet, the other moves over it.
    pose.near = [19, -33];
    pose.far = [9 + (t < 9 ? Math.sin(time * 26) * 2 : 0), -30];
    pose.eyes = "reading";
    pose.glance = 1;
  } else if (t < 9.55) {
    // She sends it off.
    pose.near = [21, -52];
  } else if (t < 10.15) {
    pose.glance = 2;
  } else if (t < 10.9) {
    pose.eyes = "happy";
  } else {
    pose.sit = 1;
    pose.eyes = t % 4 < 2.6 ? "happy" : "content";
    pose.glance = 0;
  }
  return { x, y, pose };
}

function play(p: Pixels, v: View, time: number, stage: Stage) {
  const t = within(time);
  const { deck, scale: s, sign, box, wide } = stage;
  const mid = { x: stage.letter.x + stage.letter.w / 2, y: stage.letter.y + stage.letter.h / 2 };
  const slot = { x: box.x + box.w / 2, y: box.y + 6 };
  /** How high a letter flies: under the sign. The coin goes higher on a wide
   *  stage, in front of the sign, so that it is never taken for a part of
   *  the letter under it. */
  const ceiling = sign.y + sign.h + (wide ? 6 : 16);
  const coinTop = wide ? sign.y + 6 : sign.y + sign.h + 12;

  // The sign, its box and the switch.
  const pulled = along(t, PULL.from, PULL.to);
  const lit = along(t, PULL.to, 2.6);
  signLights(p, sign, time, lit);
  veil(p, box.x - 2, box.y - 2, box.w + 4, box.h + 4, 0.55 * (1 - lit));
  flag(p, box, t >= 4.3 && t < 7.5);
  lever(p, stage.lever, deck, pulled);
  lampLight(p, stage.lamp, deck, 62, time);
  if (wide && stage.heap && Math.floor(time * 1.5) % 4 !== 0)
    type(p, stage.heap.box.x + 9, stage.heap.box.y + 18, "9999+", red);

  // Sam, his wallet and the one solid coin.
  // He lifts a hand for his own letter, and again to catch her answer.
  const CATCH = 9.95;
  const reaching = (t >= 2.6 && t < 3.25) || t >= 9.6;
  const samHop =
    t >= 2.3 && t < 2.6
      ? Math.sin(Math.PI * along(t, 2.3, 2.6)) * 3
      : t >= CATCH && t < CATCH + 1.2
        ? Math.abs(Math.sin(((t - CATCH) * Math.PI) / 0.6)) * 5
        : 0;
  const samEyes: Eyes =
    t < 2.3 ? "open" : t < 2.9 ? "wide" : t < 6.6 ? "open" : t < 7.6 ? "wide" : t < 9.2 ? "open" : t < CATCH ? "wide" : "happy";
  const sam = robot(p, stage.sam, deck - samHop, SAM, {
    t: time,
    facing: -1,
    scale: s,
    eyes: samEyes,
    glance: t < 2.3 ? Math.sin(time * 0.9) * 2 : 2,
    near: [25, -16],
    far: reaching ? stage.reach : undefined,
  });
  const samWallet = { x: round(sam.near.x), y: round(sam.near.y) + 9 };
  const samCoin = { x: samWallet.x - 1, y: samWallet.y - 16 };
  /** The letter in his raised hand, and the same place when he stands still:
   *  where his letter leaves from and her answer lands. */
  const held = { x: sam.far.x, y: sam.far.y - 4 };
  const hand = { x: stage.sam - (stage.reach[0] + 3) * s, y: deck + (stage.reach[1] + 3) * s - 4 };
  walletBack(p, samWallet.x, samWallet.y, SAMS_LEATHER);
  if (t < 6.6) {
    const glint = t >= 4.4 && t < 5.4 ? 0.5 + 0.25 * Math.sin(time * 9) : 0.3;
    p.glow(samCoin.x, samCoin.y, 20, gold, glint);
    coin(p, samCoin.x, samCoin.y, 7, 0);
    spark(p, samCoin.x + 6, samCoin.y - 6, time * 3.2, light);
    spark(p, samCoin.x - 7, samCoin.y - 2, time * 3.2 + 1.6, light);
  }
  walletFront(p, samWallet.x, samWallet.y, SAMS_LEATHER);
  if (t >= 2.3 && t < 2.9) type(p, round(stage.sam) - 4, round(sam.top) - 18, "!", gold, 2);

  // Rae.
  const { x, y, pose } = raeAt(t, time, stage);
  // The mound that she is buried under, at the foot of the heap. It is part
  // of the heap, so it stays when she has climbed out.
  const cover = () => {
    if (!stage.heap) return;
    const random = dice(31);
    for (let level = 5; level >= 0; level--)
      // On a phone it lies to the right, clear of the box's name.
      for (let dx = wide ? -21 : -7; dx <= 21; dx += 7) {
        const at = stage.buried + dx + random() * 3,
          pale = random() < 0.5;
        if (level * 5 + 4 < 31 * s * (1 - (dx / 25) ** 2)) junk(p, at, deck - 4 - level * 5 - random() * 2, pale);
      }
  };
  const emerged = t >= 0.78;
  if (emerged) cover();
  const rae = robot(p, x, y, RAE, pose);
  if (!emerged) cover();
  if (t < 0.5) {
    // The last letter comes down on her head.
    const fall = along(t, 0, 0.3) ** 2;
    junk(p, x + 3, lerp(rae.top - 70, rae.top + 3, fall), true);
  } else if (t < 1.2) {
    const k = along(t, 0.5, 1.15);
    junk(p, stage.buried - 26 * k, deck - 60 * s - 44 * k * (1 - k) + 40 * k * k, true);
    junk(p, stage.buried + 4 + 30 * k, deck - 34 * s - 50 * k * (1 - k) + 26 * k * k, false);
  }
  if (t >= 1.3 && (t < 5.3 || t >= 8.7) && t < 12.4) nameTag(p, x, rae.top - 14 + Math.sin(time * 3), "YOU", teal);
  if ((t < 2.3 || t >= 2.9) && t < 12.4) nameTag(p, stage.sam, sam.top - 16 + Math.sin(time * 3 + 2), "@SAM", "#ffd9a0");

  // The paths through the air.
  const letterPath = arc(hand, slot, Math.max(ceiling, hand.y - 14));
  const coinPath = arc(samCoin, { x: stage.rae + round(21 * s) + 1, y: deck - round(14 * s) - 6 }, coinTop);
  const answerFrom = { x: stage.rae + 24 * s, y: deck - 50 * s };
  const answerPath = arc(answerFrom, hand, ceiling);
  if (lit === 1 && t < 12.4) {
    p.c.globalAlpha = 0.45;
    dotted(p, letterPath, gold);
    if (t >= 9) dotted(p, answerPath, ice);
    p.c.globalAlpha = 1;
  }

  // Sam's letter: in his hand, in the air, in the box, then large in the middle.
  const paid = (at: { x: number; y: number }, sealed: boolean) => {
    p.glow(at.x, at.y, 20, gold, 0.45);
    envelope(p, at.x, at.y, gold, light, "#152d4c", 2);
    if (sealed) smallSeal(p, round(at.x), round(at.y) + 4);
  };
  const answer = (at: { x: number; y: number }, shine: number, size = 2) => {
    p.glow(at.x, at.y, 11 * size, ice, shine);
    envelope(p, at.x, at.y, ice, "#e4fff8", "#0f5f66", size);
  };
  if (t >= 2.6 && t < 3.25) {
    paid(held, t >= 2.95);
    // The seal comes down on it.
    const k = along(t, 2.7, 2.95);
    if (k > 0 && k < 1) smallSeal(p, round(held.x), round(held.y) + 4 - round(16 * (1 - k)));
    if (t >= 2.95 && t < 3.15) p.glow(held.x, held.y, 16, light, 0.7);
  } else if (t >= 3.25 && t < 4.3) {
    const k = glide(along(t, 3.25, 4.3));
    for (let i = 1; i < 10; i++) {
      const tail = letterPath(Math.max(0, k - i * 0.012));
      p.c.globalAlpha = 1 - i / 10;
      p.box(tail.x, tail.y, 1, 1, gold);
    }
    p.c.globalAlpha = 1;
    paid(letterPath(k), true);
  } else if (t >= 4.4 && t < 4.9) {
    const k = ease(along(t, 4.4, 4.9));
    const w = lerp(22, stage.letter.w, k),
      h = lerp(16, stage.letter.h, k);
    const at = { x: lerp(slot.x, mid.x, k), y: lerp(slot.y - 6, mid.y, k) };
    p.glow(at.x, at.y, 14 + 22 * k, gold, 0.3);
    if (w < 26) paid(at, true);
    else {
      letter(p, { x: round(at.x - w / 2), y: round(at.y - h / 2), w: round(w), h: round(h) });
      smallSeal(p, round(at.x), round(at.y) + 3);
    }
  } else if (t >= 4.9 && t < 12.5) {
    const at = stage.letter;
    const open = along(t, 7.5, 7.75);
    // When her answer is on its way, his letter is done: it goes, so that
    // the answer in his hand is what the eye finds.
    const done = along(t, 9.2, 9.6);
    p.c.globalAlpha = 1 - done;
    p.glow(mid.x, mid.y, 44, gold, (t < 7.45 ? 0.16 : 0.3) * (1 - done));
    letter(p, at, open, ease(along(t, 7.7, 8.05)), along(t, 7.9, 8.4));
    p.c.globalAlpha = 1;
    const stamp = { x: round(mid.x), y: at.y + round(at.h * 0.52) };
    if (t < 7.45) seal(p, stamp.x, stamp.y, "$10");
    else if (t < 7.8) {
      // The seal breaks when the coin has landed.
      const k = along(t, 7.45, 7.8);
      p.c.globalAlpha = 1 - k;
      for (let i = 0; i < 8; i++) {
        const a = i * 0.785 + 0.3;
        p.box(stamp.x + Math.cos(a) * (9 + 16 * k), stamp.y + Math.sin(a) * (6 + 12 * k) + 10 * k * k, 2, 1, "#d9c39a");
      }
      p.c.globalAlpha = 1;
    }
    const drop = along(t, 7.7, 8.1);
    if (drop < 1) {
      p.c.globalAlpha = 1 - drop;
      padlock(p, at.x + at.w - 9, at.y + at.h - 11 + round(26 * drop * drop), along(t, 7.45, 7.6));
      p.c.globalAlpha = 1;
    }
    // Who it is from and how much is on it, until the money moves. On a
    // narrow stage Rae's wallet opens where the tag lies, so it goes then.
    if (t < (wide ? 6.6 : 5.4)) {
      const tag = { x: round(mid.x) - 24, y: at.y + at.h + 5 };
      veil(p, tag.x - 3, tag.y - 2, 53, 11, 0.6);
      type(p, tag.x, tag.y, "@SAM", light);
      type(p, tag.x + 30, tag.y, "$10", gold);
    }
  }

  // Rae's wallet, in front of the letter. The landed coin stays in sight
  // until she starts to write.
  const raeWallet = { x: round(rae.far.x) + 2, y: round(rae.far.y) + 10 };
  const raeCoin = { x: raeWallet.x - 1, y: raeWallet.y - 16 };
  if (t >= 5.4 && t < 8.4) {
    walletBack(p, raeWallet.x, raeWallet.y, RAES_LEATHER);
    if (t >= 7.45) {
      p.glow(raeCoin.x, raeCoin.y, 22, gold, 0.5 + 0.15 * Math.sin(time * 7));
      coin(p, raeCoin.x, raeCoin.y, 7, 0);
    }
    walletFront(p, raeWallet.x, raeWallet.y, RAES_LEATHER);
  }

  // The panel of Rae's wallet. It closes when she has approved.
  if (t >= 5.4 && t < 6.7) {
    const { x: px, y: py, w, h } = stage.panel;
    const grow = Math.min(ease(along(t, 5.4, 5.6)), 1 - along(t, 6.6, 6.7));
    if (grow > 0.92) walletPanel(p, px, py, w, h, t >= 5.7 && t < 6.6);
    else {
      const gw = round(w * grow),
        gh = round(h * grow);
      p.box(px + round((w - gw) / 2) - 1, py + h - gh - 1, gw + 2, gh + 2, gold);
      p.box(px + round((w - gw) / 2), py + h - gh, gw, gh, "#0a1830");
    }
  }

  // The coin on its one way: from Sam's wallet into Rae's.
  if (t >= 6.6 && t < 7.45) {
    const k = glide(along(t, 6.6, 7.45));
    const at = coinPath(k);
    // On a wide stage the coin crosses the sign, and gold on gold is lost.
    // So the sign goes dim until the coin is past it.
    if (wide) {
      const over = Math.min(1, Math.max(0, (at.x + 14 - sign.x) / 16)) * along(t, 6.6, 6.72);
      veil(p, sign.x - 3, sign.y - 3, sign.w + 6, sign.h + 6, 0.74 * over);
    }
    // The way it came stays lit behind it, so a still shows where it is from.
    for (let i = 0; i < 60 * k; i++) {
      const tail = coinPath(i / 60);
      p.c.globalAlpha = 0.35 + (0.65 * i) / (60 * k);
      p.box(tail.x, tail.y, i % 3 ? 1 : 2, i % 3 ? 1 : 2, i % 3 ? gold : light);
    }
    p.c.globalAlpha = 1;
    for (let i = 1; i < 6; i++) {
      const tail = coinPath(Math.max(0, k - i * 0.03));
      spark(p, round(tail.x), round(tail.y) + (i % 2 ? -4 : 4), time * 9 + i, light);
    }
    p.glow(at.x, at.y, 28, gold, 0.8);
    coin(p, at.x, at.y, 9, time * 11);
  }
  if (t >= 7.45 && t < 8.6) {
    const k = along(t, 7.45, 8.6);
    p.c.globalAlpha = Math.min(1, 3 * (1 - k));
    const size = wide ? 2 : 1;
    const up = { x: round(x) - 12 * size, y: round(rae.top) - 12 - 7 * size - round(8 * ease(k)) };
    type(p, up.x, up.y + 1, "+$10", "#7c3a24", size);
    type(p, up.x, up.y, "+$10", "#ffc051", size);
    p.c.globalAlpha = 1;
    spark(p, raeCoin.x + 6, raeCoin.y - 6, time * 8, light);
  }

  // Her answer: written, folded, sent, and in Sam's hand.
  if (t >= 8.4 && t < 9) {
    const at = { x: round(rae.near.x) + 2, y: round(rae.near.y) - 6 };
    p.box(at.x - 9, at.y - 7, 18, 14, ink);
    p.box(at.x - 8, at.y - 6, 16, 12, "#e4fff8");
    [11, 13, 8].forEach((length, i) => {
      const n = Math.min(1, Math.max(0, along(t, 8.42, 8.95) * 3 - i));
      p.box(at.x - 6, at.y - 4 + i * 4, round(length * n), 2, "#17a89c");
    });
  } else if (t >= 9 && t < 9.2) {
    answer({ x: rae.near.x + 2, y: rae.near.y - 6 }, 0.4);
  } else if (t >= 9.2 && t < CATCH) {
    const k = glide(along(t, 9.2, CATCH));
    const at = answerPath(k);
    for (let i = 1; i < 10; i++) {
      const tail = answerPath(Math.max(0, k - i * 0.012));
      p.c.globalAlpha = 1 - i / 10;
      p.box(tail.x, tail.y, 1, 1, ice);
    }
    p.c.globalAlpha = 1;
    answer(at, 0.6);
  } else if (t >= CATCH) {
    // He has it: it is larger in his hand than it was in the air, and the
    // catch flashes.
    const size = wide ? 3 : 2;
    p.glow(held.x, held.y, 34, ice, 0.8 * (1 - along(t, CATCH, CATCH + 0.35)));
    answer(held, 0.5 + 0.2 * Math.sin(time * 5), size);
    spark(p, round(held.x) - 7 * size, round(held.y) - 5 * size, time * 4, light);
    spark(p, round(held.x) + 7 * size, round(held.y) + 2 * size, time * 4 + 2, ice);
    spark(p, round(held.x) + 4 * size, round(held.y) - 6 * size, time * 4 + 4, light);
  }

  // The loop ends in the dark and starts out of it.
  veil(p, 0, 0, v.w, v.h, 0.88 * Math.max(along(t, 12.5, LOOP), 1 - along(t, 0, 0.3)));
}

// ---- The two cuts of the scene ----

function across(
  width: number,
  height: number,
  unit: number,
  mobile: boolean,
  copyEnd: number,
  moon: number,
  satellite: boolean,
): View {
  const w = round(width / unit),
    h = round(height / unit);
  return {
    w,
    h,
    shore: h - (mobile ? 52 : 68),
    mobile,
    compact: false,
    copyEnd: round(copyEnd / unit),
    dock: 0,
    terminal: w,
    moonX: round(w * moon),
    // On a phone the words fill the sky, so the moon stands under them and
    // the satellite stays away.
    moonY: mobile ? round(copyEnd / unit) + 24 : round(h * 0.2),
    satellite,
  };
}

function scene(
  start: number,
  shift: (v: View) => number,
  wall: (v: View) => number,
  view: Scene["view"],
  words?: (v: View) => Words | undefined,
): Scene {
  const stages = new WeakMap<View, Stage>();
  const stage = (v: View) => {
    let made = stages.get(v);
    if (!made) stages.set(v, (made = stageOf(v, shift(v), wall(v))));
    return made;
  };
  return {
    start,
    view,
    front: (v) => ground(v, stage(v), words?.(v)),
    flights: () => {},
    lights: (p, v, time) => play(p, v, time, stage(v)),
  };
}

/** The opening of the page: the scene under the page's words. */
export const heroScene = scene(
  STILL,
  (v) => (v.mobile ? -6 : 10),
  (v) => (v.mobile ? 18 : 26),
  (width, height, host) => {
    const mobile = width <= 720;
    const copy = host.querySelector<HTMLElement>(".inbox-copy");
    const words = copy ? copy.getBoundingClientRect().bottom - host.getBoundingClientRect().top : 0;
    const unit = Math.max(
      width / 760,
      Math.min(width / (mobile ? 204 : 430), (height - words) / (mobile ? 172 : 140), 4.8),
    );
    // The headline is wide, so the stars and the satellite keep to the
    // edges of the sky. Under 1,024 pixels it reaches the satellite's place
    // even there.
    const made = { ...across(width, height, unit, mobile, words, mobile ? 0.14 : 0.09, width > 1024), compact: true };
    // In a low window the line under the headline is wide enough to run over
    // the moon, and nobody can read it there, so the moon stands above it.
    const line = host.querySelector<HTMLElement>(".inbox-line")?.getBoundingClientRect();
    if (line && !mobile) {
      const corner = host.getBoundingClientRect(),
        radius = moonRadius(made);
      if (line.left - corner.left < (made.moonX + radius) * unit)
        made.moonY = Math.min(made.moonY, round((line.top - corner.top) / unit) - radius - 2);
    }
    return made;
  },
);

/** The home page's panel: the words stand at the top left on a wide
 *  screen, so the action moves to the right. */
const BESIDE_WORDS = 1000;
const panelWords = new WeakMap<View, Words>();
export const panelScene = scene(
  STILL,
  (v) => (v.w > 500 ? 60 : v.mobile ? -6 : 10),
  (v) => (v.mobile ? 18 : 22),
  (width, height, host) => {
    const mobile = width <= 720;
    const unit =
      width >= BESIDE_WORDS
        ? Math.max(width / 640, Math.min(width / 530, height / 178))
        : Math.min(width / (mobile ? 204 : 430), height / (mobile ? 172 : 140));
    // The moon stands where nothing else does: right of the words, or over the heap.
    const made = across(width, height, unit, mobile, mobile ? -8 * unit : 0, width >= BESIDE_WORDS ? 0.9 : 0.13, false);
    const words = host.parentElement?.querySelector(".inbox-panel-words")?.getBoundingClientRect();
    if (words && width >= BESIDE_WORDS) {
      const corner = host.getBoundingClientRect();
      panelWords.set(made, {
        right: round((words.right - corner.left) / unit),
        bottom: round((words.bottom - corner.top) / unit),
      });
    }
    return made;
  },
  (v) => panelWords.get(v),
);
