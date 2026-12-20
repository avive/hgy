// Hardware-sized pixels for the harbor. The water is a separate, fine-resolution surface.
// The demo's 5 x 7 font lives in the design system; the docks letter with it.
export { dots } from "@/retro/font.ts";
export const ink = "#060c22",
  navy = "#10254a",
  ice = "#92ffed",
  teal = "#27d6c5",
  gold = "#ffad4b",
  light = "#fff2ca",
  red = "#ff613c";
export const round = Math.round;
export function dice(seed: number) {
  return () => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return seed / 4294967296;
  };
}

export function bitmap(w: number, h: number) {
  const c = document.createElement("canvas");
  c.width = w;
  c.height = h;
  return new Pixels(c.getContext("2d")!);
}

export class Pixels {
  readonly c: CanvasRenderingContext2D;
  constructor(ctx: CanvasRenderingContext2D) {
    this.c = ctx;
    ctx.imageSmoothingEnabled = false;
  }
  box(x: number, y: number, w: number, h: number, color: string) {
    this.c.fillStyle = color;
    this.c.fillRect(round(x), round(y), round(w), round(h));
  }
  line(x: number, y: number, X: number, Y: number, col: string, n = 1) {
    const steps = Math.max(1, Math.ceil(Math.max(Math.abs(X - x), Math.abs(Y - y))));
    this.c.fillStyle = col;
    for (let i = 0; i <= steps; i++)
      this.c.fillRect(round(x + ((X - x) * i) / steps), round(y + ((Y - y) * i) / steps), n, n);
  }
  stamp(x: number, y: number, art: string[], palette: Record<string, string>, mag = 1) {
    art.forEach((row, j) => {
      for (let i = 0; i < row.length; i++) {
        const col = palette[row[i]!];
        if (col) this.box(x + i * mag, y + j * mag, mag, mag, col);
      }
    });
  }
  glow(x: number, y: number, r: number, color: string, alpha = 1) {
    const c = this.c,
      g = c.createRadialGradient(x, y, 0, x, y, r);
    g.addColorStop(0, color);
    g.addColorStop(0.28, color + "65");
    g.addColorStop(1, color + "00");
    c.save();
    c.globalAlpha *= alpha;
    c.globalCompositeOperation = "lighter";
    c.fillStyle = g;
    c.fillRect(x - r, y - r, 2 * r, 2 * r);
    c.restore();
  }
  wire(x: number, y: number, X: number, Y: number, sag: number, shade: string) {
    const d = Math.abs(X - x);
    for (let i = 0; i <= d; i++) {
      const a = i / d;
      this.box(x + (X - x) * a, y + (Y - y) * a + sag * 4 * a * (1 - a), 1, 1, shade);
    }
  }
}
