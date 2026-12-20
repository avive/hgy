import { dots } from "./font.ts";
// 40 columns. The Apple display interleaves each group of eight rows
// across its 1 KiB screen page. A byte gives two vertical colour samples.
export const colors = [
  "#060605",
  "#b82846",
  "#29347c",
  "#b339bc",
  "#116342",
  "#5c6158",
  "#386acf",
  "#9cbded",
  "#874224",
  "#ff7020",
  "#a19d91",
  "#ff9c89",
  "#55cf47",
  "#ffcb42",
  "#46cea0",
  "#fff9e8",
];
const address = (x: number, row: number) => ((row & 7) << 7) + (row >> 3) * 40 + x;
export class Apple {
  page = new Uint8Array(1024);
  readonly surface = document.createElement("canvas");
  readonly ctx = this.surface.getContext("2d", { alpha: false })!;
  constructor() {
    this.surface.width = 280;
    this.surface.height = 192;
  }
  clear() {
    this.page.fill(0);
    this.ink(0, 0, 280, 192, 0);
  }
  pixel(x: number, y: number, c: number) {
    x = Math.round(x);
    y = Math.round(y);
    if (x < 0 || x > 39 || y < 0 || y > 47) return;
    const a = address(x, y >> 1);
    this.page[a] = y % 2 ? (this.page[a]! & 15) | (c << 4) : (this.page[a]! & 240) | c;
  }
  box(x: number, y: number, w: number, h: number, c: number) {
    for (let j = 0; j < h; j++) for (let i = 0; i < w; i++) this.pixel(x + i, y + j, c);
  }
  line(x: number, y: number, u: number, v: number, c: number, w = 1) {
    const steps = Math.max(1, Math.ceil(Math.max(Math.abs(u - x), Math.abs(v - y))));
    for (let i = 0; i <= steps; i++) this.box(x + ((u - x) * i) / steps, y + ((v - y) * i) / steps, w, w, c);
  }
  row(x: number, y: number, art: string) {
    for (const [i, p] of [...art].entries()) if (p !== " ") this.pixel(x + i, y, parseInt(p, 16));
  }
  stamp(x: number, y: number, art: string[]) {
    art.forEach((r, i) => this.row(x, y + i, r));
  }
  printPage(rows = 40) {
    for (let y = 0; y < rows; y++)
      for (let x = 0; x < 40; x++) {
        const c = this.page[address(x, y >> 1)]!;
        this.ink(x * 7, y * 4, 7, 4, y % 2 ? c >> 4 : c & 15);
      }
  }
  ink(x: number, y: number, w: number, h: number, c: number) {
    this.ctx.fillStyle = colors[c]!;
    this.ctx.fillRect(x, y, w, h);
  }
  text(x: number, y: number, s: string, invert = false, tone = 15) {
    x = Math.floor(x);
    if (x < 0 || x + s.length > 40 || y < 0 || y > 23) throw Error("Text outside 40x24: " + s);
    const px = 7 * x,
      py = 8 * y;
    this.ink(px, py, 7 * s.length, 8, invert ? tone : 0);
    for (const [i, ch] of [...s].entries())
      for (let r = 0; r < 7; r++)
        for (let q = 0; q < 5; q++)
          if (dots(ch, q, r)) this.ink(px + i * 7 + q + 1, py + r, 1, 1, invert ? 0 : tone);
    return x + s.length;
  }
  centre(y: number, s: string, inv = false, c = 15) {
    return this.text((40 - s.length) / 2, y, s, inv, c);
  }
  cursor(x: number, y: number, f: number) {
    if (f < 0 || Math.floor(f / 16) % 2 === 0) this.ink(7 * x, 8 * y + 1, 6, 5, 15);
  }
}
export const clamp = (x: number) => Math.max(0, Math.min(1, x));
export function smooth(x: number) {
  const t = clamp(x);
  return t * t * (3 - 2 * t);
}
