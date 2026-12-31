import { bitmap, dice, gold, ice, light, round, Pixels } from "./pixels.ts";
import { view, sky, stars, type View } from "./sky.ts";
import { broadcast, docks } from "./docks.ts";

function seaBed(v: View) {
  const p = bitmap(v.w, v.h - v.shore),
    c = p.c,
    h = c.canvas.height;
  const shade = c.createLinearGradient(0, 0, 0, h);
  shade.addColorStop(0, "#104565");
  shade.addColorStop(0.38, "#092648");
  shade.addColorStop(1, "#030c29");
  c.fillStyle = shade;
  c.fillRect(0, 0, v.w, h);
  const rand = dice(152);
  for (let i = 0; i < v.w / 3; i++) {
    const x = rand() * v.w;
    const col = rand() < 0.13 ? gold : rand() < 0.45 ? ice : "#3c8ccc";
    const depth = rand() ** 2 * 32;
    for (let y = 0; y < depth; y += 1 + rand() * 2) {
      c.globalAlpha = (1 - y / depth) * rand() * 0.46;
      p.box(x + (rand() - 0.5) * y * 0.43, y, rand() * (2 + 0.17 * y), 1, col);
    }
  }
  return c.canvas;
}

// Project a moving sheet of wave samples. At the horizon each row of
// pixels is close to its neighbour. At the camera we can see through it.
function water(
  c: CanvasRenderingContext2D,
  v: View,
  t: number,
  ptr: number,
  surge: number,
  xs: Float32Array,
  ys: Float32Array,
) {
  const { w, h, shore } = v;
  const middle = w * 0.5,
    depth = h - shore;
  const span = Math.min(w * 0.5, 235),
    n = v.mobile ? 72 : 110;
  const rows = v.mobile ? 35 : 49;
  const delta = (span * 2) / n;
  const lines = new Path2D();
  const specks = [new Path2D(), new Path2D(), new Path2D()];
  const lane = (t * 0.41) % 1;
  for (let j = 0; j < rows + 4; j++) {
    const u = (j + 1) / rows,
      z = u * u;
    const drift = (ptr * 0.05 - 0.04) * span * z;
    const y = shore + 3 + (depth - 1) * z;
    const width = delta * (0.62 + 0.57 * z);
    const rise = (0.4 + z) * 3.6;
    const phi = 9 * u - t * 1.9;
    const flare = Math.exp(-((u - lane) ** 2) * 165) * Math.sin(lane * Math.PI);
    for (let i = 0; i <= n; i++) {
      const x = (i - n / 2) * width + middle + drift;
      const dx = x - middle;
      const angle = dx * 0.044 + phi;
      const amplitude =
        Math.sin(angle) * 0.8 +
        0.55 * Math.sin(dx * 0.087 + 10 * u + t * 1.4) +
        0.62 * Math.cos(0.034 * dx - 18 * u + t * 2);
      const displacement = surge ? surge * Math.cos(dx * 0.04 + u * 12) * 0.78 : 0;
      const Y = y + rise * (amplitude - displacement);
      const tint = amplitude + flare * 1.7 + surge;
      const size = (0.16 + 0.48 * u) * (1 + Math.max(0, tint) * 0.36);
      if (i === 0) lines.moveTo(x, Y);
      if (j % 3 === 0) lines.lineTo(x, Y);
      if (i % 4 === 0 && j > 0) {
        lines.moveTo(xs[i]!, ys[i]!);
        lines.lineTo(x, Y);
      }
      if (i % 2 === 0 || j % 2 === 0)
        specks[tint > 0.9 ? 2 : tint > -0.28 ? 1 : 0]!.rect(x - size * 0.5, Y - size * 0.5, size, size);
      ys[i] = Y;
      xs[i] = x;
    }
  }
  c.save();
  c.beginPath();
  c.rect(0, shore, w, depth);
  c.clip();
  c.globalCompositeOperation = "lighter";
  c.strokeStyle = "#2280a570";
  c.lineWidth = 0.23;
  c.stroke(lines);
  for (const [i, col] of ["#14678583", "#1baaaaad", "#67f7f4e6"].entries()) {
    c.fillStyle = col;
    c.fill(specks[i]!);
  }
  c.restore();
}

function packet(p: Pixels, x: number, y: number, color: string, large: boolean) {
  p.glow(x, y, large ? 13 : 8, color, 0.52);
  p.stamp(
    round(x) - 5,
    round(y) - 3,
    [
      ".ccccccccc.",
      "ckkkkkkkkkc",
      "cwckkkkkcwc",
      "cwwckkkcwwc",
      "cwwwcccwwwc",
      "cwwwwwwwwwc",
      "cwwwwwwwwwc",
      ".ccccccccc.",
    ],
    { c: color, k: "#152d4c", w: light },
  );
}

function courier(p: Pixels, v: View, t: number, highlight: number) {
  const c = p.c;
  const { shore, terminal, dock } = v;
  for (let i = 0; i < 4; i++) {
    const bright = highlight >= 0 && i === 0;
    const left = dock + 11 + 18 * (i % 2),
      right = terminal - 9 - i * 5;
    const base = shore + 8 + i * 3;
    const clearance = Math.max(18, Math.min(48, shore - v.copyEnd - 5));
    const arc = [1, 0.68, 0.5, 0.33][i]! * clearance;
    const reverse = i % 2 === 1;
    const col = bright ? light : reverse ? gold : ice;
    const k = bright ? Math.min(1, highlight / 1.1) : (t / (5 + i * 1.32) + i * 0.293 + 0.32) % 1;
    const xAt = (f: number) => left + f * (right - left);
    const yAt = (f: number) => base - 4 * arc * f * (1 - f) - 9 * (1 - f);
    c.beginPath();
    c.moveTo(left, base - 9);
    c.quadraticCurveTo((left + right) / 2, base - 2 * arc - 4.5, right, base);
    c.strokeStyle = col + (i === 0 ? "a1" : "67");
    c.lineWidth = 0.34;
    c.setLineDash(i === 0 ? [] : [1.4, 1.7]);
    c.stroke();
    c.setLineDash([]);
    const pos = reverse ? 1 - k : k;
    for (let j = 1; j < 25; j++) {
      const f = pos + (reverse ? 1 : -1) * j * 0.004;
      if (f < 0 || f > 1) break;
      c.globalAlpha = 1 - j / 25;
      p.box(xAt(f), yAt(f), 1, 1, col);
    }
    c.globalAlpha = 1;
    const x = xAt(pos),
      y = yAt(pos);
    if (i < 2) packet(p, x, y, col, bright);
    else {
      p.glow(x, y, 6, col, 0.9);
      p.box(x - 1, y - 1, 2, 2, light);
    }
  }
}

/** What stands and moves in front of the sky and the water. */
export interface Scene {
  /** The seconds into the scene at which it starts, and the still that a
   *  visitor who turned motion off sees. */
  start: number;
  view(width: number, height: number, host: HTMLElement): View;
  /** What never moves, drawn once for each size. */
  front(v: View): HTMLCanvasElement;
  /** Behind the docks, at the browser's physical resolution. */
  flights(p: Pixels, v: View, t: number, highlight: number): void;
  /** In front of the docks, in the scene's own pixels. */
  lights(p: Pixels, v: View, t: number, boost: number, look: number): void;
}

/** Where the words over a scene end, from the top of its host. */
export function lastLine(host: HTMLElement): number {
  const words = host.querySelector<HTMLElement>(".port-start");
  return words ? words.getBoundingClientRect().bottom - host.getBoundingClientRect().top : 0;
}

const harbor: Scene = {
  start: 0.65,
  view: (width, height, host) => view(width, height, lastLine(host)),
  front: docks,
  flights: courier,
  lights: broadcast,
};

// Cache the slow drawings at the size of the old machine. Only the signal,
// water and light are sampled at the browser's physical resolution.
// `watch` hears the scene's second after every frame, so the words beside
// a scene can follow it.
export function operate(
  canvas: HTMLCanvasElement,
  host: HTMLElement,
  scene: Scene = harbor,
  watch?: (seconds: number) => void,
) {
  const ctx = canvas.getContext("2d", { alpha: false });
  if (!ctx) return;
  let active = false,
    inFrame = false,
    t = scene.start,
    raf = 0,
    then = 0,
    boost = -20;
  let target = 0,
    look = 0;
  const xs = new Float32Array(111),
    ys = new Float32Array(111);
  let sized = false;
  let v: View, back: HTMLCanvasElement, front: HTMLCanvasElement, sea: HTMLCanvasElement;
  let sprites: Pixels;
  const paint = () => {
    const c = ctx,
      s = sprites.c;
    const scaleX = canvas.width / v.w,
      scaleY = canvas.height / v.h;
    c.setTransform(scaleX, 0, 0, scaleY, 0, 0);
    c.imageSmoothingEnabled = false;
    c.drawImage(back, 0, 0);
    c.drawImage(sea, 0, v.shore);
    const age = t - boost;
    const pulse = age < 2.4 ? Math.sin((age * Math.PI) / 2.4) : 0;
    water(c, v, t, look, pulse, xs, ys);
    s.clearRect(0, 0, v.w, v.h);
    stars(sprites, v, t);
    scene.flights(new Pixels(c), v, t, age < 1.12 ? age : -1);
    s.drawImage(front, 0, 0);
    scene.lights(sprites, v, t, age > 1.05 && age < 3.1 ? 1 : 0, look);
    c.drawImage(s.canvas, 0, 0);
    watch?.(t);
  };
  const resize = () => {
    const { clientWidth: w, clientHeight: h } = host;
    if (!w || !h) {
      sized = false;
      sync();
      return;
    }
    const ratio = Math.min(window.devicePixelRatio || 1, 2, 2120 / w);
    canvas.width = round(w * ratio);
    canvas.height = round(h * ratio);
    v = scene.view(w, h, host);
    back = sky(v);
    front = scene.front(v);
    sea = seaBed(v);
    sprites = bitmap(v.w, v.h);
    sized = true;
    paint();
    sync();
  };
  function animate(now: number) {
    if (now - then >= 1000 / 31) {
      const dt = Math.min(0.085, Math.max(0, now - then) / 1000);
      t += dt;
      then = now;
      look += (target - look) * (1 - Math.exp(-dt * 8));
      paint();
    }
    raf = requestAnimationFrame(animate);
  }
  function sync() {
    cancelAnimationFrame(raf);
    if (active && sized && inFrame && !document.hidden) {
      then = performance.now();
      raf = requestAnimationFrame(animate);
    }
  }
  const visibility = new IntersectionObserver((entries) => {
    inFrame = entries.at(-1)?.isIntersecting ?? false;
    sync();
  });
  const resizeEvents = new ResizeObserver(resize);
  function atMonitor(clientX: number, clientY: number, bounds = host.getBoundingClientRect()) {
    if (!sized || !bounds.width || !bounds.height) return false;
    const x = ((clientX - bounds.left) * v.w) / bounds.width - v.terminal;
    const y = ((clientY - bounds.bottom) * v.h) / bounds.height;
    return x >= -41 && x <= 43 && y >= -93 && y <= -4;
  }
  function pointer(e: PointerEvent) {
    const bounds = host.getBoundingClientRect();
    if (!bounds.width || !sized) return;
    canvas.classList.toggle("over-monitor", atMonitor(e.clientX, e.clientY, bounds));
    target = (2 * (e.clientX - bounds.left)) / bounds.width - 1;
  }
  function leave() {
    target = 0;
    canvas.classList.remove("over-monitor");
  }
  resize();
  visibility.observe(host);
  resizeEvents.observe(host);
  // The words over a scene decide where its action starts, so the scene is
  // drawn again when they change their size, as they do when a font arrives.
  const words = host.querySelector(".port-copy, .inbox-copy");
  if (words) resizeEvents.observe(words);
  host.addEventListener("pointermove", pointer);
  host.addEventListener("pointerleave", leave);
  document.addEventListener("visibilitychange", sync);
  return {
    atMonitor,
    play(on: boolean) {
      active = on;
      sync();
    },
    send() {
      if (active) boost = t;
    },
    /** Shows the scene at one second: a step of its story, or its still. */
    seek(seconds: number) {
      t = seconds;
      if (sized) paint();
    },
    dispose() {
      cancelAnimationFrame(raf);
      visibility.disconnect();
      resizeEvents.disconnect();
      host.removeEventListener("pointermove", pointer);
      host.removeEventListener("pointerleave", leave);
      document.removeEventListener("visibilitychange", sync);
    },
  };
}
