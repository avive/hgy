// BAR CHARTS IN BLOCK CHARACTERS (design doc 22 §6.4 Activity, §6.6): a
// value as a run of full blocks and one partial block, `▏▎▍▌▋▊▉█`, in the
// font's own glyphs. The bars are drawn whole; the fill animation, when it
// runs, only reveals them (`bbs-bar` in `bbs.css`).

const FULL = "\u2588";
/** One eighth of a cell to seven eighths. */
const PARTIAL = ["", "\u258f", "\u258e", "\u258d", "\u258c", "\u258b", "\u258a", "\u2589"] as const;

/** `value` as a bar `width` cells long at `max`. Any value above zero shows
 *  at least one eighth, so a small figure is never drawn as none. */
export function barText(value: number, max: number, width: number): string {
  if (!(value > 0) || !(max > 0) || !(width > 0)) return "";
  const eighths = Math.max(1, Math.round((Math.min(value, max) / max) * width * 8));
  return FULL.repeat(Math.floor(eighths / 8)) + PARTIAL[eighths % 8]!;
}
