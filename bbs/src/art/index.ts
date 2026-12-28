// THE BBS'S ART (design doc 22 §6.6), as the screens use it. `defineArt` is
// not here on purpose: only the files of `src/art/` make art, and
// `../draw-art.tsx` draws only what they made.

export { isArt, type Art, type CellSize } from "./art.ts";
export { BANNERS, BANNER_WORDS, isBannerRoute, type BannerRoute } from "./banners.ts";
export { EARTH_STEPS, earthMark } from "./earth-mark.ts";
export { MAGNIFIER, MAILBOX } from "./pictures.ts";
export { agentMark, markFromDigest } from "./marks.ts";
