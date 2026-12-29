// Generate the website's SVGs, raster icons and multi-resolution ICO from
// the same bespoke lettering as the H1. Run with Node 26 and rsvg-convert.
import { execFileSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { carve } from "../../design-system/chrome/lettering.ts";
const path = (name: string) => fileURLToPath(new URL(name, import.meta.url));
const publicDir = path("../public/");
const chrome = path("../../design-system/chrome/");
const ink = "#08142b",
  cream = "#fff9e5",
  amber = "#ffb556";
const brand = carve("Hyperground");
const width = brand.width + 9;
const svg = (width: number, height: number, body: string) =>
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' +
  width +
  " " +
  height +
  '" width="' +
  width +
  '" height="' +
  height +
  '" shape-rendering="crispEdges">\n' +
  body +
  "\n</svg>\n";
const wordmark = (color: string, cursor: string) =>
  svg(
    width,
    14,
    '<title>Hyperground</title>\n<path fill="' +
      color +
      '" d="' +
      brand.d +
      '"/>\n<path fill="' +
      cursor +
      '" d="M' +
      (width - 6) +
      ' 3h6v8h-6z"/>',
  );
for (const [name, logo] of [
  ["hyperground", wordmark(ink, "#e08016")],
  ["hyperground-light", wordmark(cream, amber)],
] as const) {
  writeFileSync(chrome + name + ".svg", logo);
}
// The mark has two optical sizes. Draw the tab at 16 logical pixels with
// its own two-pixel cursor. Keep the app mark clear of platform masks.
function keycap(kind: "tab" | "key" | "touch" | "mask") {
  const tab = kind === "tab",
    full = kind === "touch" || kind === "mask";
  const shape = (color: string, d: string) => '<path fill="' + color + '" d="' + d + '"/>\n';
  const plastic = "#ffe4ae",
    high = "#fff5d6",
    orange = "#f46519",
    side = "#d29455",
    edge = "#99603e";
  const cap = full
    ? '<rect width="32" height="32" fill="' +
      plastic +
      '"/>\n' +
      shape(high, "M0 0h32v2H0z") +
      shape(side, "M0 28h32v4H0z") +
      shape(edge, "M0 31h32v1H0z")
    : shape(edge, "M5 0h22v1h2v1h1v1h1v2h1v22h-1v2h-1v1h-1v1h-2v1H5v-1H3v-1H2v-1H1v-2H0V5h1V3h1V2h1V1h2Z") +
      shape(side, "M4 2h24v1h2v2h2v20h-1v2h-1v2h-2v1H4v-1H2v-2H1v-2H0V5h2V3h2z") +
      shape(high, "M5 0h22v1h2v1h1v1h1v2h1v16h-1v2h-1v1h-2v1H4v-1H2v-1H1v-2H0V5h1V3h1V2h1V1h2z") +
      shape(plastic, "M5 2h22v1h2v1h1v1h1v16h-1v2h-1v1h-2v1H5v-1H3v-1H2v-2H1V5h1V4h1V3h2z");
  const glyphs =
    shape(
      ink,
      "M3 7h3v5h3V7h3v14H9v-6H6v6H3z M16 7h6v1h1v1h1v3h-3v-2h-4v8h4v-2h-2v-3h5v6h-1v1h-1v1h-6v-1h-1v-1h-1V9h1V8h1z",
    ) + shape(orange, "M25 16h5v5h-5z");
  if (tab)
    return svg(
      16,
      16,
      "<title>HG</title>\n" +
        shape(side, "M2 0h12v1h1v1h1v12h-1v1h-1v1H2v-1H1v-1H0V2h1V1h1z") +
        shape(plastic, "M2 0h12v1h1v1h1v10h-1v1h-1v1H2v-1H1v-1H0V2h1V1h1z") +
        shape(ink, "M1 3h2v3h1V3h2v8H4V8H3v3H1z M8 3h4v2H9v1H8v3h2V8H9V7h3v4H8v-1H7V4h1z") +
        shape("#e8580e", "M13 9h2v2h-2z"),
    );
  return svg(
    32,
    32,
    "<title>HG</title>\n" +
      cap +
      (full ? '<g transform="translate(3.625 4.5) scale(.75)">' + glyphs + "</g>" : glyphs),
  );
}
const icon = keycap("tab");
const png = (source: string, pixels: number) =>
  execFileSync("rsvg-convert", ["--width", String(pixels)], { input: source, maxBuffer: 5 * 1024 * 1024 });
writeFileSync(publicDir + "favicon.svg", icon);
writeFileSync(path("../../docs-site/public/favicon.svg"), icon);
writeFileSync(path("../../design-system/brand/hg.svg"), keycap("key"));
for (const [name, size, kind] of [
  ["apple-touch-icon", 180, "touch"],
  ["icon-192", 192, "key"],
  ["icon-512", 512, "key"],
  ["icon-maskable-512", 512, "mask"],
] as const)
  writeFileSync(publicDir + name + ".png", png(keycap(kind), size));
const exportDir = path("../../design-system/brand/");
for (const [name, source] of [
  ["hyperground", wordmark(ink, "#e08016")],
  ["hyperground-light", wordmark(cream, amber)],
] as const) {
  writeFileSync(exportDir + name + ".png", png(source, 1520));
}
writeFileSync(exportDir + "hg.png", png(keycap("key"), 1024));

// ICO permits multiple square PNGs, each with an index to its own bytes.
const sizes = [16, 32, 48, 64];
const entries = Buffer.alloc(6 + 16 * sizes.length);
entries.writeUInt16LE(1, 2);
entries.writeUInt16LE(sizes.length, 4);
let offset = entries.length;
const frames = sizes.map((size, i) => {
  const frame = png(size === 16 ? icon : keycap("key"), size),
    p = 6 + 16 * i;
  entries[p] = entries[p + 1] = size;
  entries.writeUInt16LE(1, p + 4);
  entries.writeUInt16LE(32, p + 6);
  entries.writeUInt32LE(frame.length, p + 8);
  entries.writeUInt32LE(offset, p + 12);
  offset += frame.length;
  return frame;
});
writeFileSync(publicDir + "favicon.ico", Buffer.concat([entries, ...frames]));
console.log("Hyperground wordmark", width, "x 14. HG icons", sizes.join(", "), "and app sizes.");
