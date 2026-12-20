// THE MONITOR'S SIZE (design doc 22 §6.2): 80 columns wherever they fit, as
// the Apple IIe's 80-column card drew them, and 40 on a phone. The width is
// the room the page frame gives the monitor; the dots follow §6.2's table.

export interface MonitorSize {
  columns: 40 | 80;
  /** One dot, in CSS px. A character cell is 7 dots wide and 8 tall. */
  dotWidth: number;
  dotHeight: number;
}

/** The 80-column dot is never under 1.5 CSS px wide (§13 test 42). */
export const WIDE_FROM = 1120;
export const EIGHTY_FROM = 840;

export function monitorSize(width: number): MonitorSize {
  if (width >= WIDE_FROM) return { columns: 80, dotWidth: 2, dotHeight: 3 };
  if (width >= EIGHTY_FROM) return { columns: 80, dotWidth: 1.5, dotHeight: 2.25 };
  // The monitor fills the width: 280 dots across, at most 3 x 3.
  const dot = Number.isFinite(width) && width > 0 ? Math.min(3, width / 280) : 1;
  return { columns: 40, dotWidth: dot, dotHeight: dot };
}
