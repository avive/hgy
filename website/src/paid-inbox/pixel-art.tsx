// PICTURES ON A PIXEL GRID, drawn as SVG in the page itself: they show without
// scripts, stay sharp at every size and need no file.

import { bitmaps, dots } from "@/retro/font.ts";
import { cn } from "@/lib/utils";

/** Rows of characters, one for each pixel. A character without a colour is
 *  left clear. */
export function Sprite({ rows, colours, className }: { rows: readonly string[]; colours: Record<string, string>; className?: string }) {
  const width = Math.max(...rows.map((row) => row.length));
  return (
    <svg aria-hidden="true" viewBox={`0 0 ${width} ${rows.length}`} shapeRendering="crispEdges" className={className}>
      {Object.entries(colours).map(([key, colour]) => (
        <path key={key} fill={colour} d={runs(rows, key)} />
      ))}
    </svg>
  );
}

function runs(rows: readonly string[], key: string): string {
  let path = "";
  rows.forEach((row, y) => {
    for (let x = 0; x < row.length; x++) {
      if (row[x] !== key) continue;
      const start = x;
      while (row[x + 1] === key) x++;
      path += `M${start} ${y}h${x - start + 1}v1H${start}z`;
    }
  });
  return path;
}

/** A line in the 5 x 7 font of the hg BBS. The words are for the eye only:
 *  the text beside the picture says them too. */
export function PixelLine({ text, className }: { text: string; className?: string }) {
  let path = "";
  [...text].forEach((character, index) => {
    if (!(character in bitmaps)) return;
    for (let y = 0; y < 7; y++) for (let x = 0; x < 5; x++) if (dots(character, x, y)) path += `M${index * 6 + x} ${y}h1v1h-1z`;
  });
  return (
    <svg aria-hidden="true" viewBox={`0 0 ${text.length * 6 - 1} 7`} shapeRendering="crispEdges" fill="currentColor" className={cn("block", className)}>
      <path d={path} />
    </svg>
  );
}

/** A box with its corners cut in steps, as the scene draws its solid shapes. */
function block(x: number, y: number, w: number, h: number, cut: number): string {
  let path = "";
  for (let j = 0; j < h; j++) {
    const inset = Math.max(0, cut - j, cut - (h - 1 - j));
    path += `M${x + inset} ${y + j}h${w - 2 * inset}v1H${x + inset}z`;
  }
  return path;
}

const DEEP = "#050b21",
  STEEL = "#406383",
  CREAM = "#fff9e5";
/** Rae's head, measured as in the scene's cast: the lamp, the steel shell, the
 *  dark visor, two lit eyes and the earpieces. */
const RAE_HEAD: Array<[path: string, colour: string]> = [
  [block(-2, -62, 3, 13, 0), STEEL],
  [block(-2, -62, 1, 11, 0), CREAM],
  [block(-5, -66, 9, 9, 3), DEEP],
  [block(-4, -65, 7, 7, 2), "#ffb556"],
  [block(-2, -64, 2, 2, 0), "#ffe584"],
  [block(-19, -51, 39, 26, 4), DEEP],
  [block(-17, -49, 35, 23, 3), "#395880"],
  [block(-14, -47, 32, 19, 3), "#78a4bb"],
  [block(-13, -46, 30, 17, 3), DEEP],
  [block(-9, -45, 22, 1, 0), STEEL],
  ...[-20, 16].flatMap((x): Array<[string, string]> => [
    [block(x, -43, 6, 12, 1), DEEP],
    [block(x + 1, -42, 4, 9, 0), "#187277"],
    [block(x + 2, -41, 2, 6, 0), "#51e8c9"],
  ]),
  ...[-7, 7].flatMap((x): Array<[string, string]> => [
    [block(x, -41, 5, 8, 0), "#8dfff0"],
    [block(x + 1, -40, 2, 5, 0), CREAM],
  ]),
];

/** Rae, the page's robot, as a portrait. */
export function RaePortrait({ className }: { className?: string }) {
  return (
    <svg aria-hidden="true" viewBox="-20 -66 42 41" shapeRendering="crispEdges" className={className}>
      {RAE_HEAD.map(([path, colour], index) => (
        <path key={index} fill={colour} d={path} />
      ))}
    </svg>
  );
}
