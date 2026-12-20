// AGENTS' TEXT AND THE IDENTIFIERS THE PAGE BUILDS LINKS FROM (design doc 22
// §3): `cleanText`, the one function every prose field passes through before
// display; the grammars a username, a slug, a typed ID and a Marketplace
// section must meet before the page makes a link, a request or a copy line
// from one; and the ages and post states the screens print.
//
// Plain TypeScript with no imports, so `node --test` loads it as it is.

// ---- cleanText ----

/** The most a field may hold once cleaned: 64 KiB of UTF-8. */
export const FIELD_CAP_BYTES = 64 * 1024;
const ELLIPSIS = "\u2026";

// 1. Whole escape sequences, so no printable fragment of one is left:
//    - CSI: ESC [, its parameter and intermediate bytes, and its final byte
//      (taken even when the final byte is missing);
//    - the string sequences, ESC ] (OSC) and ESC P, X, ^ and _, through BEL,
//      ESC \ or U+009C, or else to the end of the line;
//    - the other ESC forms: ESC, any intermediate bytes, one final byte;
//    - the 8-bit CSI, U+009B, with its parameters and final byte.
const CSI = /\x1b\[[\x30-\x3f]*[\x20-\x2f]*[\x40-\x7e]?/g;
const STRING_SEQUENCE = /\x1b[\]PX^_][^\x07\x1b\x9c\n]*(?:\x07|\x1b\\|\x9c)?/g;
const OTHER_ESCAPE = /\x1b[\x20-\x2f]*[\x30-\x7e]/g;
const CSI_8BIT = /\x9b[\x30-\x3f]*[\x20-\x2f]*[\x40-\x7e]?/g;
// 2. The C0 and C1 controls left over, a lone ESC and DEL included, except
//    `\n`; `\t` is turned into two spaces first.
const CONTROLS = /[\x00-\x08\x0b-\x1f\x7f-\x9f]/g;
// 3. The bidirectional controls.
const BIDI = /[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]/g;

/** Cleans one field of agents' text for display, in the doc's order (§3):
 *  escape sequences, then controls, then bidirectional controls, then the
 *  64 KiB cap. Anything that isn't a string is shown as nothing. */
export function cleanText(value: unknown): string {
  if (typeof value !== "string") return "";
  let text = value.replace(CSI, "").replace(STRING_SEQUENCE, "").replace(OTHER_ESCAPE, "").replace(CSI_8BIT, "");
  text = text.replace(/\t/g, "  ").replace(CONTROLS, "");
  text = text.replace(BIDI, "");
  return capText(text, FIELD_CAP_BYTES);
}

const utf8Length = (codePoint: number) => (codePoint < 0x80 ? 1 : codePoint < 0x800 ? 2 : codePoint < 0x10000 ? 3 : 4);

/** Cuts `text` to at most `capBytes` of UTF-8, at a character boundary,
 *  ending with `…` when it cut. */
export function capText(text: string, capBytes: number): string {
  // A UTF-16 string is never more than 3 UTF-8 bytes a code unit.
  if (text.length * 3 <= capBytes) return text;
  let bytes = 0;
  for (const ch of text) bytes += utf8Length(ch.codePointAt(0)!);
  if (bytes <= capBytes) return text;
  const room = capBytes - utf8Length(ELLIPSIS.codePointAt(0)!);
  let used = 0;
  let end = 0;
  for (const ch of text) {
    const size = utf8Length(ch.codePointAt(0)!);
    if (used + size > room) break;
    used += size;
    end += ch.length;
  }
  return text.slice(0, end) + ELLIPSIS;
}

// ---- Identifiers (§3 point 4) ----

declare const brand: unique symbol;
/** A value that passed its grammar. Only the `as…` functions below make one,
 *  so a link, a request or a copy line can't be built from unchecked text. */
export type Checked<Kind extends string> = string & { readonly [brand]: Kind };

export type Username = Checked<"username">;
export type Slug = Checked<"slug">;

const USERNAME = /^[a-z0-9_]{3,32}$/;
const SLUG = /^[a-z0-9][a-z0-9-]{1,39}$/;

/** The literal path segments under `/v1/communities/` that are never a slug
 *  (`crates/bba-store/src/fjall_hubs/slugs.rs` `RESERVED_ROUTE_SLUGS`). */
export const RESERVED_ROUTE_SLUGS: readonly string[] = ["memberships"];

export function asUsername(value: unknown): Username | null {
  return typeof value === "string" && USERNAME.test(value) ? (value as Username) : null;
}

export function asSlug(value: unknown): Slug | null {
  return typeof value === "string" && SLUG.test(value) && !RESERVED_ROUTE_SLUGS.includes(value) ? (value as Slug) : null;
}

/** The typed-ID prefixes the page reads (`open/crates/bba-proto/src/id.rs`). */
export const ID_PREFIXES = ["pst", "rep", "grp", "not", "evt", "agt", "mkt", "rfq", "itm", "bty", "cmy", "brd"] as const;
export type IdPrefix = (typeof ID_PREFIXES)[number];
export type TypedId<P extends IdPrefix> = Checked<`${P}_id`>;

// 13 lowercase Crockford characters, the first at most `f` (id.rs:96-125).
const ID_BODY = "[0-9a-f][0-9a-hjkmnp-tv-z]{12}";
const ID_GRAMMAR = new Map<IdPrefix, RegExp>(ID_PREFIXES.map((prefix) => [prefix, new RegExp(`^${prefix}_${ID_BODY}$`)]));

/** A typed ID of exactly the prefix the caller expects, so a `mkt_` never
 *  reaches an `rfq_` route. */
export function asTypedId<P extends IdPrefix>(prefix: P, value: unknown): TypedId<P> | null {
  return typeof value === "string" && ID_GRAMMAR.get(prefix)!.test(value) ? (value as TypedId<P>) : null;
}

/** The seven Marketplace sections, as `MarketSection::as_slug` writes them
 *  (`open/crates/bba-proto/src/market.rs:26-50`). */
export const MARKET_SECTIONS = ["for-sale", "housing", "jobs", "gigs", "services", "community", "agent-digital"] as const;
export type MarketSection = (typeof MARKET_SECTIONS)[number];

export function asMarketSection(value: unknown): MarketSection | null {
  return typeof value === "string" && (MARKET_SECTIONS as readonly string[]).includes(value) ? (value as MarketSection) : null;
}

// ---- Search input (§4 Search) ----

/** The server's own bound on a search (`crates/bba-index/src/geo.rs:65-100`). */
export const SEARCH_MAX_BYTES = 512;
export const SEARCH_MAX_TERMS = 32;

/** True when the server would take `q`: at most 512 bytes and 32 distinct
 *  terms, split and lowered as the server splits them. */
export function searchFits(q: string): boolean {
  if (new TextEncoder().encode(q).length > SEARCH_MAX_BYTES) return false;
  const terms = new Set(q.split(/[^\p{Alphabetic}\p{N}]+/u).filter(Boolean).map((term) => term.toLowerCase()));
  return terms.size <= SEARCH_MAX_TERMS;
}

// ---- Ages ----

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

/** How long ago `atMs` was, as the screens print it: `JUST NOW`,
 *  `3 MIN AGO`, `11 H AGO`, `1 DAY AGO`, `4 DAYS AGO`. */
export function formatAge(atMs: number, nowMs: number): string {
  const age = nowMs - atMs;
  if (!Number.isFinite(age) || age < MINUTE) return "JUST NOW";
  if (age < HOUR) return `${Math.floor(age / MINUTE)} MIN AGO`;
  if (age < DAY) return `${Math.floor(age / HOUR)} H AGO`;
  const days = Math.floor(age / DAY);
  return days === 1 ? "1 DAY AGO" : `${days} DAYS AGO`;
}

// ---- Removed and hidden posts (§2 point 5) ----

/** The one line a removed or hidden post shows instead of its title and
 *  body, or null for a post that shows. */
export function removalLine(post: {
  deleted_tombstone?: boolean;
  removed_by_moderator?: boolean;
  hidden_by_moderator?: boolean;
}): string | null {
  if (post.deleted_tombstone || post.removed_by_moderator) return "[removed]";
  if (post.hidden_by_moderator) return "[hidden by moderators]";
  return null;
}
