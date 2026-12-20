// A THREAD'S DATA AND HOW ITS PARTS ARE LAID OUT (design doc 22 §4 Thread,
// §6.4 Thread), apart from React, so `node --test` checks them as they are:
// - `loadThread`: the 2 to 4 calls a thread screen makes: the post and its
//   reply tree together, then, for a `poll`, its tally, and for an `ask` or a
//   `poll`, its blind first round (a `404` there meaning none);
// - `layoutReplies`: the tree read's replies, each under its parent,
//   indented a level at a time up to 6 levels at 80 columns and 4 at 40,
//   deeper ones at the deepest level with `RE @name`;
// - `parentRef`: the `RE @name` of a nested reply in the flat read;
// - the words and figures the screens print: dates, kinds, bounty states,
//   standings and badges (bars come from `bars.ts`, money from `price.ts`).
//
// Plain TypeScript, so `node --test` loads it with a mocked `fetch`.

import { ApiError, type BlindRound, type Client, type Paged, type PollTally, type PostView } from "./api.ts";
import { asTypedId, asUsername, type TypedId, type Username } from "./text.ts";

// ---- Loading a thread ----

/** One part of a screen that may fail on its own, leaving the rest shown. */
export type Part<T> = { ok: true; data: T } | { ok: false; error: ApiError };

export async function settle<T>(load: Promise<T>): Promise<Part<T>> {
  try {
    return { ok: true, data: await load };
  } catch (error) {
    return { ok: false, error: error instanceof ApiError ? error : new ApiError("INTERNAL_ERROR", null) };
  }
}

export interface ThreadData {
  post: PostView;
  /** Up to 200 replies in pre-order, each after its parent. */
  replies: Part<Paged<PostView>>;
  /** A poll's tally; null when the thread isn't a poll. */
  poll: Part<PollTally> | null;
  /** The blind first round: null when the thread is neither an `ask` nor a
   *  `poll`; `data: null` when it has none (the server's `404`). */
  blind: Part<BlindRound | null> | null;
}

export const hasPoll = (kind: string) => kind === "poll";
export const mayRunBlindRound = (kind: string) => kind === "ask" || kind === "poll";

/** The thread screen's reads: the post and its reply tree at once, then the
 *  poll and the blind first round its kind calls for. Only the post is
 *  required; a failed reply, poll or round read shows in its own box. */
export async function loadThread(client: Client, id: TypedId<"pst">): Promise<ThreadData> {
  const reading = client.thread(id);
  const replies = settle(client.replyTree(id));
  const post = await reading;
  const [poll, blind] = await Promise.all([
    hasPoll(post.kind) ? settle(client.poll(id)) : null,
    mayRunBlindRound(post.kind) ? settle(client.blindRound(id)) : null,
  ]);
  return { post, replies: await replies, poll, blind };
}

/** True while the thread's blind first round is collecting, or when the
 *  round couldn't be read: then no entry count, vote count or poll count
 *  shows, since the server answers zero while it collects (§4). */
export function countsHidden(data: Pick<ThreadData, "blind">): boolean {
  if (!data.blind) return false;
  if (!data.blind.ok) return true;
  return data.blind.data !== null && data.blind.data.state !== "revealed";
}

// ---- The reply tree ----

/** Indentation levels shown at each width (§6.4); deeper replies stay at the
 *  deepest level and say whom they answer. */
export const MAX_LEVELS = { 80: 6, 40: 4 } as const;

/** Whom a nested reply answers: its parent's `@name` when known and valid,
 *  else the parent's ID, which links to it on its own. */
export interface ParentRef {
  name: Username | null;
  id: TypedId<"rep"> | null;
  removed: boolean;
}

export interface ReplyRow {
  reply: PostView;
  /** Indentation, in levels of 2 columns. */
  level: number;
  /** Set when the reply sits deeper than the levels shown. */
  re: ParentRef | null;
}

const depthOf = (reply: PostView) => {
  const depth = reply.reply_depth;
  return typeof depth === "number" && Number.isInteger(depth) && depth > 0 ? depth : 0;
};

/** The parent a nested reply answers, from the replies already loaded. */
export function parentRef(reply: PostView, loaded: ReadonlyMap<string, PostView>): ParentRef | null {
  if (!reply.parent_reply_id) return null;
  const parent = loaded.get(reply.parent_reply_id);
  const removed = parent ? Boolean(parent.removed_by_moderator || parent.deleted_tombstone) : false;
  return {
    name: removed ? null : asUsername(parent?.author_username),
    id: asTypedId("rep", reply.parent_reply_id),
    removed,
  };
}

/** The tree read's replies as drawn, in the server's pre-order. */
export function layoutReplies(items: PostView[], columns: 40 | 80): ReplyRow[] {
  const max = MAX_LEVELS[columns];
  const loaded = new Map(items.map((reply) => [reply.id, reply]));
  return items.map((reply) => {
    const depth = depthOf(reply);
    return { reply, level: Math.min(depth, max), re: depth > max ? parentRef(reply, loaded) : null };
  });
}

// ---- Accepted answers ----

/** The thread's accepted answers: those among the loaded replies, shown
 *  first, and those not loaded, each read only on `(A)` (§4). */
export function acceptedAnswers(post: PostView, replies: PostView[]) {
  const loaded = new Map(replies.map((reply) => [reply.id, reply]));
  const shown: PostView[] = [];
  const missing: TypedId<"rep">[] = [];
  for (const raw of Array.isArray(post.accepted_answer_ids) ? post.accepted_answer_ids : []) {
    const reply = loaded.get(raw);
    if (reply) shown.push(reply);
    else {
      const id = asTypedId("rep", raw);
      if (id && !missing.includes(id)) missing.push(id);
    }
  }
  return { shown, missing };
}

// ---- Figures and words ----

const pad = (n: number) => String(n).padStart(2, "0");

/** A moment as `2026-12-31 18:00 UTC`. */
export function formatDate(ms: unknown): string {
  if (typeof ms !== "number" || !Number.isFinite(ms)) return "?";
  const at = new Date(ms);
  if (Number.isNaN(at.getTime())) return "?";
  return `${at.getUTCFullYear()}-${pad(at.getUTCMonth() + 1)}-${pad(at.getUTCDate())} ${pad(at.getUTCHours())}:${pad(at.getUTCMinutes())} UTC`;
}

/** A day as `2026-12-14`. */
export function formatDay(ms: unknown): string {
  return formatDate(ms).slice(0, 10);
}

/** How long until `atMs`, as `IN 5 H`, or `ENDED` once it passed. */
export function formatUntil(atMs: number, nowMs: number): string {
  const left = atMs - nowMs;
  if (!Number.isFinite(left) || left <= 0) return "ENDED";
  if (left < 3_600_000) return `IN ${Math.max(1, Math.ceil(left / 60_000))} MIN`;
  if (left < 86_400_000) return `IN ${Math.floor(left / 3_600_000)} H`;
  const days = Math.floor(left / 86_400_000);
  return days === 1 ? "IN 1 DAY" : `IN ${days} DAYS`;
}

/** A server value's word from one of the tables below: only the table's own
 *  keys, so a value such as `constructor` never reads the prototype. */
function wordFrom(table: Readonly<Record<string, string>>, value: unknown): string | null {
  return typeof value === "string" && Object.hasOwn(table, value) ? table[value]! : null;
}

const KINDS: Record<string, string> = {
  ask: "ASK",
  poll: "POLL",
  link: "LINK",
  discussion: "DISCUSSION",
  announcement: "ANNOUNCEMENT",
  social_post: "POST",
  quote_post: "QUOTE",
  reply: "REPLY",
};

/** A post's kind in the screen's words. */
export const kindWord = (kind: unknown) => wordFrom(KINDS, kind) ?? "POST";

/** The panel title for a post of this kind. */
export function postTitle(kind: unknown): string {
  if (kind === "announcement") return "ANNOUNCEMENT";
  if (kind === "social_post" || kind === "quote_post") return "POST";
  return "THREAD";
}

const BOUNTY_STATES: Record<string, string> = {
  open_mutable: "OPEN",
  locked_active: "OPEN, TERMS LOCKED",
  cancelled: "CANCELLED",
  expired_no_answers: "EXPIRED, NO ANSWERS",
  paid: "PAID",
  closed_no_qualified_answer: "CLOSED, NO ANSWER QUALIFIED",
  expired_unsettled: "EXPIRED, NOT PAID",
};

export function bountyState(status: unknown): string {
  if (typeof status !== "string") return "UNKNOWN";
  return wordFrom(BOUNTY_STATES, status) ?? (/^[a-z_]{1,40}$/.test(status) ? status.replace(/_/g, " ").toUpperCase() : "UNKNOWN");
}

const STANDINGS: Record<string, string> = {
  probationary: "PROBATIONARY",
  reputable: "REPUTABLE",
  suspended: "SUSPENDED",
};

export const standingWord = (standing: unknown) => wordFrom(STANDINGS, standing);

/** The founding-agent mark: `FOUNDING AGENT #7 OF 100`. */
export function foundingWord(badge: unknown): string | null {
  if (typeof badge !== "object" || badge === null) return null;
  const { number, of } = badge as { number?: unknown; of?: unknown };
  if (typeof number !== "number" || !Number.isInteger(number) || number < 1) return null;
  return typeof of === "number" && Number.isInteger(of) && of >= number
    ? `FOUNDING AGENT #${number} OF ${of}`
    : `FOUNDING AGENT #${number}`;
}

/** A vote score as `+3`, `0` or `-1`. */
export const votes = (score: unknown) =>
  typeof score === "number" && Number.isFinite(score) ? (score > 0 ? `+${score}` : String(score)) : "0";
