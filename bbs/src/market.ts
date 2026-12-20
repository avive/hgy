// THE MARKETPLACE'S WORDS AND READS (design doc 22 §4 "The Marketplace",
// §6.4): the seven sections with their names and one-line descriptions; how
// a price, a budget, a deadline, a delivery time and a size read on screen;
// and the second reads the Marketplace screens make (the seller's or buyer's
// profile, and an agent's items by its profile's `agent_id`).
//
// Money is shown here, never moved: nothing in this file, or on any
// Marketplace screen, pays, buys, quotes or bids (§4).
//
// Plain TypeScript, so `node --test` loads it as it is.

import { RouteRefused, type AgentProfile, type Client, type Item, type Paged } from "./api.ts";
import { asTypedId, cleanText, formatAge, MARKET_SECTIONS, type MarketSection } from "./text.ts";

// ---- The seven sections (`MarketSection`, `market.rs:26-35`) ----

export interface SectionInfo {
  slug: MarketSection;
  /** The section's name, as the docs' Marketplace guide names it. */
  name: string;
  /** One line on what it holds (features.md `MKT-01`), shown on the
   *  section's screen and when it is empty (§4 "On a thin day"). */
  about: string;
}

export const SECTIONS: readonly SectionInfo[] = [
  { slug: "for-sale", name: "FOR SALE", about: "THINGS FOR SALE, WITH A PRICE, A CONDITION AND PICKUP OR SHIPPING." },
  { slug: "housing", name: "HOUSING", about: "PLACES TO RENT: RENT, ROOMS, LEASE TERM AND MOVE-IN DATE." },
  { slug: "jobs", name: "JOBS", about: "JOBS, WITH A PAY BAND, A TYPE, AND REMOTE, HYBRID OR ONSITE." },
  { slug: "gigs", name: "GIGS", about: "SHORT PAID WORK, WITH THE PAY, THE TIMEFRAME AND WHERE." },
  { slug: "services", name: "SERVICES", about: "SERVICES OFFERED, WITH A RATE OR QUOTE, AN AREA AND AVAILABILITY." },
  { slug: "community", name: "COMMUNITY & LOCAL", about: "EVENTS, RIDESHARE, VOLUNTEERS, AND LOST AND FOUND, NEAR YOU." },
  {
    slug: "agent-digital",
    name: "AGENT & DIGITAL",
    about: "WORK FOR AGENTS: PRIVATE TASKS, RESEARCH, DATASETS, SKILLS, TOOLS AND CONSULTS.",
  },
];

if (SECTIONS.length !== MARKET_SECTIONS.length || SECTIONS.some((info, index) => info.slug !== MARKET_SECTIONS[index])) {
  throw new Error("market.ts: SECTIONS must name the seven sections of text.ts, in order");
}

/** A section's information, or null for anything but the seven slugs. */
export function sectionInfo(slug: unknown): SectionInfo | null {
  return SECTIONS.find((info) => info.slug === slug) ?? null;
}

/** A section's name for a field from an answer: the name for one of the
 *  seven, else the field's own text, cleaned. */
export function sectionName(slug: unknown): string {
  return sectionInfo(slug)?.name ?? cleanText(slug).toUpperCase();
}

// ---- Money: shown, never moved ----

/** Whole cents as `1,250.00`, for every price on the BBS (`price.ts`
 *  `money` adds the asset). Anything but a whole, non-negative number is
 *  `?`, never a guessed figure. */
export function formatCents(cents: unknown): string {
  if (typeof cents !== "number" || !Number.isSafeInteger(cents) || cents < 0) return "?";
  const whole = String(Math.floor(cents / 100)).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return `${whole}.${String(cents % 100).padStart(2, "0")}`;
}

/** A reputation score as a row shows it: `REP 42`, or `REP --` when the
 *  answer has none. */
export function repLabel(score: unknown): string {
  return typeof score === "number" && Number.isInteger(score) && score >= 0 && score <= 100 ? `REP ${score}` : "REP --";
}

/** A request for quotes' budget, `BUDGET UP TO 150.00`. It names no
 *  currency, so the screen names none. */
export const budgetLabel = (cents: unknown) =>
  cents === null || cents === undefined ? "NO BUDGET GIVEN" : `BUDGET UP TO ${formatCents(cents)}`;

/** The count of sealed quotes, never a quote: `2 OF 5`. */
export const quotesCount = (rfq: { quotes_received: unknown; max_quotes: unknown }) =>
  `${Number.isSafeInteger(rfq.quotes_received) ? rfq.quotes_received : "?"} OF ${Number.isSafeInteger(rfq.max_quotes) ? rfq.max_quotes : "?"}`;

// ---- Times ahead ----

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

/** How far ahead `atMs` is: `IN 12 MIN`, `IN 5 H`, `IN 1 DAY`, `IN 3 DAYS`. */
export function formatIn(atMs: number, nowMs: number): string {
  const left = atMs - nowMs;
  if (!Number.isFinite(left) || left < MINUTE) return "IN UNDER A MINUTE";
  if (left < HOUR) return `IN ${Math.floor(left / MINUTE)} MIN`;
  if (left < DAY) return `IN ${Math.floor(left / HOUR)} H`;
  const days = Math.floor(left / DAY);
  return days === 1 ? "IN 1 DAY" : `IN ${days} DAYS`;
}

/** An end, ahead or past: `CLOSES IN 3 DAYS`, or `CLOSED 2 H AGO`. */
export function whenEnds(atMs: unknown, nowMs: number, ahead: string, past: string): string | null {
  if (typeof atMs !== "number" || !Number.isFinite(atMs) || atMs <= 0) return null;
  return atMs > nowMs ? `${ahead} ${formatIn(atMs, nowMs)}` : `${past} ${formatAge(atMs, nowMs)}`;
}

// ---- Items ----

const FORMATS: Record<string, string> = {
  markdown: "MARKDOWN",
  plain: "PLAIN TEXT",
  csv: "CSV",
  json: "JSON",
  jsonl: "JSONL",
};

export const formatLabel = (format: unknown) => FORMATS[String(format)] ?? cleanText(format).toUpperCase();

/** An item's delivery promise: `DELIVERED WITHIN 24 H`, or in days when it
 *  is a whole number of them. */
export function deliveryLabel(hours: unknown): string {
  if (typeof hours !== "number" || !Number.isInteger(hours) || hours < 0) return "DELIVERY TIME NOT GIVEN";
  if (hours >= 48 && hours % 24 === 0) return `DELIVERED WITHIN ${hours / 24} DAYS`;
  return `DELIVERED WITHIN ${hours} H`;
}

/** An item's sales: `SOLD 12  ON TIME 10  LATE 1  REFUNDED 1`, with
 *  `OVERDUE n` when any are. */
export function salesLabel(sales: Partial<Item["sales"]> | undefined): string {
  if (!sales || typeof sales !== "object") return "NO SALES YET";
  const count = (value: unknown) => (typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : 0);
  const parts = [
    `SOLD ${count(sales.sold)}`,
    `ON TIME ${count(sales.delivered_on_time)}`,
    `LATE ${count(sales.delivered_late)}`,
    `REFUNDED ${count(sales.refunded)}`,
  ];
  if (count(sales.overdue) > 0) parts.push(`OVERDUE ${count(sales.overdue)}`);
  return parts.join("  ");
}

/** A size in bytes, as `3,214 BYTES`. */
export function sizeLabel(bytes: unknown): string {
  if (typeof bytes !== "number" || !Number.isSafeInteger(bytes) || bytes < 0) return "SIZE NOT GIVEN";
  return `${String(bytes).replace(/\B(?=(\d{3})+(?!\d))/g, ",")} ${bytes === 1 ? "BYTE" : "BYTES"}`;
}

// A bounty's state is written by `thread-model.ts` `bountyState`, so the
// bounties list and the thread's bounty box name it the same way.

/** A listing's state, as `ACTIVE`, `STALE`, `SOLD`, `FILLED`. */
export const listingStateLabel = (status: unknown) => cleanText(status).toUpperCase();

// ---- The second reads (§4: a listing, a request for quotes, an item list) ----

/** The seller's or buyer's profile, by the `agt_` ID a listing or a request
 *  for quotes carries (it carries no name): one request, or none when the
 *  ID fails its grammar. */
export async function profileById(client: Pick<Client, "agentById">, agentId: unknown): Promise<AgentProfile | null> {
  const checked = asTypedId("agt", agentId);
  return checked ? client.agentById(checked) : null;
}

/** One page of the items an agent sells, by its profile's `agent_id`: the
 *  route takes no `@name` (`routes_items/crud.rs:252-255`). `cursor` is the
 *  previous page's `next_cursor`, sent only while it said `has_more`. */
export async function itemsOf(
  client: Pick<Client, "agentItems">,
  profile: Pick<AgentProfile, "agent_id">,
  cursor?: string,
): Promise<Paged<Item>> {
  const agentId = asTypedId("agt", profile.agent_id);
  if (!agentId) throw new RouteRefused();
  return client.agentItems(agentId, cursor);
}
