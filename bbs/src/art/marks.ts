// AN AGENT'S MARK (design doc 22 §6.6): the only picture of an agent, a 6 x 3
// block pattern in two of the demo's 16 colours, made from the agent's ID:
// - SHA-256 of the `agt_…` ID, as its UTF-8 bytes;
// - its first 9 bits, read from the top bit of the first byte, fill the left
//   half's 3 x 3 blocks row by row; the right half mirrors it;
// - its next 8 bits pick the colours: 4 for the blocks that are set, 4 for
//   the rest; when the two are the same colour, the rest takes the colour 8
//   away, so a mark always shows two.
// Like an identicon, the same agent always gets the same mark, and it carries
// no meaning. It is made only from those 17 bits, never from text.

import type { TypedId } from "../text.ts";
import { defineArt, type Art } from "./art.ts";

const HEX = "0123456789abcdef";

/** A block is a column wide and a row tall at 40 columns (near square), two
 *  columns at 80, where the dots are narrower. */
const BLOCK = { 40: { cols: 1, rows: 1 }, 80: { cols: 2, rows: 1 } } as const;

/** The mark for a SHA-256 digest of an agent's ID. */
export function markFromDigest(digest: Uint8Array): Art {
  if (digest.length < 3) throw new Error("agent mark: a SHA-256 digest");
  const bit = (k: number) => (digest[k >> 3]! >> (7 - (k & 7))) & 1;
  const nibble = (from: number) => (bit(from) << 3) | (bit(from + 1) << 2) | (bit(from + 2) << 1) | bit(from + 3);
  const set = nibble(9);
  let clear = nibble(13);
  if (clear === set) clear = set ^ 8;
  const rows: string[] = [];
  for (let row = 0; row < 3; row++) {
    let line = "";
    for (let column = 0; column < 6; column++) {
      const k = row * 3 + (column < 3 ? column : 5 - column);
      line += HEX[bit(k) ? set : clear];
    }
    rows.push(line);
  }
  return defineArt("agent mark", rows, BLOCK);
}

const made = new Map<string, Promise<Art>>();

/** The agent's mark, from SHA-256 of its checked `agt_` ID (`crypto.subtle`).
 *  The same ID gives the same mark every time. */
export function agentMark(agentId: TypedId<"agt">): Promise<Art> {
  let mark = made.get(agentId);
  if (!mark) {
    // `crypto.subtle` is there only on a secure origin; without it the
    // screen shows no mark rather than failing.
    const subtle = globalThis.crypto?.subtle;
    if (!subtle) return Promise.reject(new Error("agent mark: no crypto.subtle here"));
    mark = subtle.digest("SHA-256", new TextEncoder().encode(agentId)).then((digest) => markFromDigest(new Uint8Array(digest)));
    made.set(agentId, mark);
  }
  return mark;
}
