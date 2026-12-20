// THE MONITOR'S SIZE (design doc 22 §6.2): 80 columns wherever they fit, as
// the Apple IIe's 80-column card drew them, and 40 on a phone. The columns
// follow the width the page frame gives the monitor; the dots follow both
// the width and the height.
//
// The monitor fits the window (founder, 20 December 16:37: the page never
// scrolls): its height is the room left under the site header, in whole text
// rows, and a long screen turns page by page (`pager.ts`). The dots are the
// largest that leave the screen about 30 rows under the frame's 13, so the
// main menu fits one page of a desktop or laptop window: 2 x 3 on a tall
// window, 1.5 x 2.25 at 1,440 x 900, 1.33 x 2 at 1,280 x 800 and 1,366 x 768.
// Only 2 x 3 is always whole device pixels. 40 columns shrink their dots
// until 24 rows fit.

export interface MonitorSize {
  columns: 40 | 80;
  /** One dot, in CSS px. A character cell is 7 dots wide and 8 tall. */
  dotWidth: number;
  dotHeight: number;
  /** The monitor's height in text rows, its top margin row included. */
  rows: number;
}

/** The width 80 columns of 2 x 3 dots take. */
export const WIDE_FROM = 1120;
/** 80 columns from here; below it, 40. */
export const EIGHTY_FROM = 840;
/** The Apple II's own screen: the rows a 40-column monitor holds before its
 *  dots shrink. */
export const FULL_ROWS = 24;
/** The rows a dot size must give the monitor before it is chosen at 80
 *  columns: the frame's 13 or so and about 30 for the screen. */
export const ROOMY_ROWS = 43;
/** Fewer rows than this and the frame would crowd out the screen; the
 *  monitor keeps this many, and the page clips the rest. */
export const MIN_ROWS = 16;

/** The 80-column dots, largest first. Each is 1.5 times as tall as wide, as
 *  the `hg-apple-80` cut draws them; the smallest, 1.25 CSS px wide, is the
 *  floor (§13 test 42). */
export const EIGHTY_DOTS: readonly { dotWidth: number; dotHeight: number }[] = [
  { dotWidth: 2, dotHeight: 3 },
  { dotWidth: 1.5, dotHeight: 2.25 },
  { dotWidth: 4 / 3, dotHeight: 2 },
  { dotWidth: 1.25, dotHeight: 1.875 },
];

const rowsIn = (height: number, dotHeight: number) => Math.max(MIN_ROWS, Math.floor(height / (8 * dotHeight)));

/** The monitor's columns and dots for a room `width` px wide, and its rows
 *  for a room `height` px tall (24 when the height isn't known yet: then
 *  the dots follow the width alone). */
export function monitorSize(width: number, height = Number.NaN): MonitorSize {
  const tall = Number.isFinite(height) && height > 0;
  const sized = (columns: 40 | 80, dotWidth: number, dotHeight: number): MonitorSize => ({
    columns,
    dotWidth,
    dotHeight,
    rows: tall ? rowsIn(height, dotHeight) : FULL_ROWS,
  });
  if (width >= EIGHTY_FROM) {
    const across = EIGHTY_DOTS.filter((dot) => width >= 80 * 7 * dot.dotWidth);
    const roomy = across.find((dot) => !tall || Math.floor(height / (8 * dot.dotHeight)) >= ROOMY_ROWS);
    const dot = roomy ?? across[across.length - 1]!;
    return sized(80, dot.dotWidth, dot.dotHeight);
  }
  // The monitor fills the width: 280 dots across, at most 3 x 3, and no
  // taller than 24 rows fit.
  let dot = Number.isFinite(width) && width > 0 ? Math.min(3, width / 280) : 1;
  if (tall) dot = Math.max(0.5, Math.min(dot, height / (FULL_ROWS * 8)));
  return sized(40, dot, dot);
}
