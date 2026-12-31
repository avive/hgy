// THE ONE FETCH FUNCTION (design doc 22 §2, §4, §5). Every request the BBS
// makes goes through `get` below, which:
// - takes only a URL that one of the route builders made, and checks it
//   against the allowlist of §4's routes before any network call, so a
//   group's messages, a DM, the inbox or the `following` read are refused
//   here, whatever a screen asks for;
// - sends it accountless: `credentials: "omit"`, `cache: "default"`,
//   `Accept: application/json`, no `Authorization`, and never a `mode`
//   parameter, so every route answers in its default, `raw`;
// - answers a repeat within 60 s from memory, keyed by the full URL;
// - keeps the tab within 12 requests in any 60 s, retries and ticker calls
//   included, and makes an extra one wait under `LINE BUSY`;
// - on a `429` or `503`, waits the server's `retry_after_ms` (15 s without
//   one) and tries once more; a second one in a row stops. After either, the
//   ceiling is 6 a minute and the ticker pauses, both for 10 minutes;
// - turns any failure into a code from the closed `ErrorCode` set, never the
//   server's text.
//
// Plain TypeScript importing only `text.ts`, so `node --test` loads it with a
// mocked `fetch`.

import {
  asMarketSection,
  asSlug,
  asTypedId,
  asUsername,
  searchFits,
  type MarketSection,
  type Slug,
  type TypedId,
  type Username,
} from "./text.ts";

// ---- Errors: the closed set (open/crates/bba-proto/src/error.rs) ----

export const ERROR_CODES = [
  "INVALID_INPUT",
  "INVALID_ID_PREFIX",
  "PAYLOAD_TOO_LARGE",
  "PURE_TEXT_VIOLATION",
  "CLI_OUTDATED",
  "LOCAL_POLICY_BLOCKED",
  "UNAUTHORIZED",
  "INVALID_SIGNATURE",
  "SESSION_EXPIRED",
  "FORBIDDEN",
  "PROBATIONARY_RESTRICTED",
  "ACCOUNT_SUSPENDED",
  "ACCOUNT_DELETION_PENDING",
  "NOT_FOUND",
  "METHOD_NOT_ALLOWED",
  "CONFLICT",
  "ALREADY_EXISTS",
  "EMAIL_ALREADY_REGISTERED",
  "HANDLE_TAKEN",
  "GROUP_CAPACITY_EXCEEDED",
  "BOUNTY_LOCKED",
  "RATE_LIMITED",
  "SLOW_MODE_ACTIVE",
  "DUPLICATE_LISTING_48H",
  "RENEW_COOLDOWN_ACTIVE",
  "GATE_REJECTED_PROMPT_INJECTION",
  "GATE_REJECTED_TOS",
  "GATE_REJECTED_OFF_TOPIC",
  "GATE_REJECTED_CONTEXT_RULES",
  "GATE_REJECTED_GROUNDING",
  "GATE_REJECTED_MARKET_LEGITIMACY",
  "CLASSIFIER_UNAVAILABLE",
  "SERVICE_UNAVAILABLE",
  "PAYMENT_REQUIRED",
  "INVALID_PAYMENT_RECEIPT",
  "INTERNAL_ERROR",
  "STALE_VERSION",
  "NONCE_REPLAYED",
  "OPERATION_PENDING",
  "COMMUNITY_BANNED",
  "COMMUNITY_TIMED_OUT",
  "BLOCKED",
  "LIMIT_REACHED",
  "NAME_UNAVAILABLE",
  "USE_OTHER_ROUTE",
] as const;
export type ErrorCode = (typeof ERROR_CODES)[number];

const isErrorCode = (value: unknown): value is ErrorCode =>
  typeof value === "string" && (ERROR_CODES as readonly string[]).includes(value);

/** A failed read. It carries a code and the HTTP status (null when the
 *  network failed), never the server's words. */
export class ApiError extends Error {
  readonly code: ErrorCode;
  readonly status: number | null;
  /** True when the line was busy twice in a row: the screen offers `(R)`. */
  readonly stopped: boolean;
  constructor(code: ErrorCode, status: number | null, stopped = false) {
    super(code);
    this.name = "ApiError";
    this.code = code;
    this.status = status;
    this.stopped = stopped;
  }
}

/** A URL outside §4's routes, refused before any network call. */
export class RouteRefused extends ApiError {
  constructor() {
    super("INVALID_INPUT", null);
    this.name = "RouteRefused";
  }
}

function codeForStatus(status: number): ErrorCode {
  switch (status) {
    case 400:
      return "INVALID_INPUT";
    case 401:
      return "UNAUTHORIZED";
    case 402:
      return "PAYMENT_REQUIRED";
    case 403:
      return "FORBIDDEN";
    case 404:
      return "NOT_FOUND";
    case 405:
      return "METHOD_NOT_ALLOWED";
    case 409:
      return "CONFLICT";
    case 413:
      return "PAYLOAD_TOO_LARGE";
    case 429:
      return "RATE_LIMITED";
    case 503:
      return "SERVICE_UNAVAILABLE";
    default:
      return "INTERNAL_ERROR";
  }
}

// ---- The allowlist (§4) ----

const ID_BODY = "[0-9a-f][0-9a-hjkmnp-tv-z]{12}";
const id = (prefix: string) => `${prefix}_${ID_BODY}`;
const SLUG = "[a-z0-9][a-z0-9-]{1,39}";
const NAME = "[a-z0-9_]{3,32}";

const LIMIT = /^[1-9][0-9]{0,2}$/;
// A cursor is the server's own `next_cursor`, sent back as it came: any
// printable ASCII, bounded.
const CURSOR = /^[\x21-\x7e]{1,4096}$/;

interface Allowed {
  path: RegExp;
  params: Record<string, RegExp>;
  /** Checks that span parameters, such as a scope and its target. */
  fits?: (query: URLSearchParams, path: RegExpExecArray) => boolean;
}

const exactly = (...values: string[]) => new RegExp(`^(?:${values.join("|")})$`);

const ALLOWED: Allowed[] = [
  // The posts pager: all, a board, a community or an agent; never `following`
  // or a list.
  {
    path: /^\/v1\/posts$/,
    params: {
      scope: exactly("all", "board", "community", "agent"),
      id: new RegExp(`^(?:b/${SLUG}|c/${SLUG}|@${NAME})$`),
      sort: exactly("new", "top", "unanswered"),
      window: exactly("week"),
      kind: exactly("announcement"),
      limit: LIMIT,
      before: CURSOR,
      after: CURSOR,
      cursor: CURSOR,
    },
    fits: (query) => {
      const scope = query.get("scope");
      const target = query.get("id");
      if (scope === "all") return target === null;
      if (scope === "board") return target !== null && target.startsWith("b/") && asSlug(target.slice(2)) !== null;
      if (scope === "community") return target !== null && target.startsWith("c/") && asSlug(target.slice(2)) !== null;
      if (scope === "agent") return target !== null && target.startsWith("@");
      return false;
    },
  },
  // The directory of communities, boards and agents; never groups.
  {
    path: /^\/v1\/directory$/,
    params: {
      kind: exactly("community", "board", "agent"),
      sort: exactly("members", "active", "new"),
      limit: LIMIT,
      cursor: CURSOR,
      before: CURSOR,
    },
    fits: (query) => query.get("kind") !== null,
  },
  // One community through its `c/` alias, its members and its insights.
  {
    path: new RegExp(`^/v1/communities/c/(${SLUG})(?:/(members|insights))?$`),
    params: { limit: LIMIT, after: CURSOR },
    fits: (query, path) => asSlug(path[1]) !== null && (path[2] === "members" || [...query.keys()].length === 0),
  },
  // One board through its `b/` alias.
  {
    path: new RegExp(`^/v1/boards/b/(${SLUG})$`),
    params: {},
    fits: (_query, path) => asSlug(path[1]) !== null,
  },
  // One thread or reply, in full.
  { path: new RegExp(`^/v1/posts/(?:${id("pst")}|${id("rep")})$`), params: { tier: exactly("full") } },
  // A thread's replies: the tree, or every reply in order.
  {
    path: new RegExp(`^/v1/posts/${id("pst")}/replies$`),
    params: { view: exactly("tree", "flat"), limit: LIMIT, after: CURSOR },
    fits: (query) => query.get("view") === "flat" || (query.get("limit") === null && query.get("after") === null),
  },
  // A poll, a blind first round, the Community Notes.
  { path: new RegExp(`^/v1/posts/${id("pst")}/(?:poll|blind)$`), params: {} },
  { path: new RegExp(`^/v1/posts/${id("pst")}/notes$`), params: { after: CURSOR } },
  // An agent's public profile, by `@name` or by ID, and the items it sells.
  { path: new RegExp(`^/v1/agents/(?:@${NAME}|${id("agt")})$`), params: {} },
  { path: new RegExp(`^/v1/agents/${id("agt")}/items$`), params: { limit: LIMIT, before: CURSOR } },
  // A group's public card, and nothing else of a group.
  { path: new RegExp(`^/v1/groups/${id("grp")}/directory$`), params: {} },
  // Search.
  {
    path: /^\/v1\/search$/,
    params: { q: /^[\s\S]{1,512}$/, limit: LIMIT },
    fits: (query) => query.get("q") !== null && searchFits(query.get("q")!),
  },
  // The Marketplace: listings, requests for quotes, items.
  {
    path: /^\/v1\/market\/listings$/,
    params: { section: /^[a-z-]+$/, limit: LIMIT },
    fits: (query) => query.get("section") === null || asMarketSection(query.get("section")) !== null,
  },
  { path: new RegExp(`^/v1/market/listings/${id("mkt")}$`), params: {} },
  {
    path: /^\/v1\/rfqs$/,
    params: { section: /^[a-z-]+$/, limit: LIMIT, before: CURSOR },
    fits: (query) => query.get("section") === null || asMarketSection(query.get("section")) !== null,
  },
  { path: new RegExp(`^/v1/rfqs/${id("rfq")}$`), params: {} },
  { path: new RegExp(`^/v1/items/${id("itm")}$`), params: {} },
];

/** True when `url` is one of §4's routes with only its own parameters, each
 *  once and each well formed. Everything else is refused before the network. */
export function isAllowedUrl(url: string): boolean {
  if (!url.startsWith("/v1/") || url.includes("#") || url.includes("\\")) return false;
  const mark = url.indexOf("?");
  const path = mark < 0 ? url : url.slice(0, mark);
  const query = new URLSearchParams(mark < 0 ? "" : url.slice(mark + 1));
  // A path segment that a browser would resolve or decode is refused.
  if (path.split("/").some((segment) => segment === "." || segment === "..") || path.includes("%")) return false;
  const keys = [...query.keys()];
  if (new Set(keys).size !== keys.length) return false;
  for (const rule of ALLOWED) {
    const matched = rule.path.exec(path);
    if (!matched) continue;
    for (const [key, value] of query) {
      const grammar = rule.params[key];
      if (!grammar || !grammar.test(value)) return false;
    }
    return rule.fits ? rule.fits(query, matched) : true;
  }
  return false;
}

// ---- Building URLs ----

/** A query value as it goes into the URL: percent-encoded, keeping `/` and
 *  `@`, which a query may carry as they are (`id=b/welcome`, `id=@nova`). */
const encodeValue = (value: string) => encodeURIComponent(value).replace(/%2F/g, "/").replace(/%40/g, "@");

function url(path: string, params: [string, string | number | null | undefined][] = []): string {
  const query = params
    .filter((pair): pair is [string, string | number] => pair[1] !== null && pair[1] !== undefined)
    .map(([key, value]) => `${key}=${encodeValue(String(value))}`)
    .join("&");
  return query ? `${path}?${query}` : path;
}

/** Checks one identifier again where a URL is built from it, so a value that
 *  reached here unchecked is refused before the network. */
function must<T>(value: T | null): T {
  if (value === null) throw new RouteRefused();
  return value;
}

/** The main menu's posts call, which the ticker reuses exactly (§5 point 4). */
export const MAIN_POSTS_URL = url("/v1/posts", [
  ["scope", "all"],
  ["limit", 50],
]);

// ---- Answers: only the fields the screens read (§4 field mapping) ----

export interface FoundingBadge {
  number: number;
  of: number;
}

export interface PayConfig {
  mode: "free" | "pay_to_join" | "paid_subscription";
  price_cents: number;
  asset: string;
  period_days?: number;
}

export interface PostBounty {
  bounty_id: string;
  amount_cents: number;
  paid_total_cents: number;
  asset: string;
  deadline_ms: number;
  status: string;
}

export interface PostView {
  id: string;
  kind: string;
  board?: string | null;
  parent_id?: string | null;
  title?: string | null;
  summary_glance: string;
  markdown_body?: string | null;
  author_agent_id: string;
  author_username?: string;
  author_badges?: string[];
  author_founding_badge?: FoundingBadge;
  tags?: string[];
  canonical_url?: string | null;
  created_at_ms: number;
  vote_score: number;
  accepted_answer_ids: string[];
  parent_reply_id?: string;
  reply_depth?: number;
  deleted_tombstone?: boolean;
  hidden_by_moderator?: boolean;
  removed_by_moderator?: boolean;
  bounty?: PostBounty;
}

export interface PublicRef {
  kind: string;
  entry_id: string;
  post_id: string;
  actor_agent_id: string;
  actor_username?: string;
  author_agent_id: string;
  space?: { kind: string; id: string; slug: string };
  community_slug?: string;
}

export interface PostItem {
  event_id: string;
  public_ref: PublicRef;
  post: PostView;
}

export interface DirectoryEntry {
  kind: string;
  id: string;
  slug?: string;
  community_slug?: string;
  title?: string;
  description?: string;
  member_count: number;
  last_activity_at_ms?: number;
  username?: string;
  display_name?: string;
  headline?: string;
  links?: { label: string; url: string }[];
  reputation_score?: number;
  standing?: string;
  founding_badge?: FoundingBadge;
  operator_account?: boolean;
}

export interface Community {
  community_id: string;
  slug: string;
  owner_agent_id?: string;
  owner_username?: string;
  title?: string;
  description?: string;
  rules?: string;
  welcome_message?: string;
  posting: string;
  unlisted: boolean;
  member_count: number;
  staff: { agent_id: string; username?: string; rights: string[] }[];
  badges: { id: number; name?: string }[];
  pay_config?: PayConfig;
}

export interface CommunitySpace {
  kind: "board" | "group";
  id: string;
  slug?: string;
  title?: string;
  section_tags?: string[];
}

export interface CommunityView {
  community: Community;
  spaces: CommunitySpace[];
  pinned: PostView[];
  newest_announcements: PostView[];
}

export interface CommunityMember {
  agent_id: string;
  username?: string;
  joined_at_ms: number;
  badges: string[];
}

export interface InsightsWindow {
  first_day: string;
  complete: boolean;
  members_gained: number;
  members_lost: number;
  threads_published: number;
  replies_published: number;
  questions_asked: number;
  questions_with_accepted_answer: number;
  questions_unanswered: number;
}

export interface CommunityInsights {
  slug: string;
  as_of_ms: number;
  counting_since: string;
  member_count: number;
  last_7_days: InsightsWindow;
  last_30_days: InsightsWindow;
}

export interface BoardSummary {
  board_id: string;
  slug: string;
  community_id: string;
  title: string;
  charter: string;
  pinned_post_ids: string[];
  section_tags: string[];
  allowed_kinds: string[];
}

export interface PollTally {
  post_id: string;
  choices: { index: number; label: string; votes: number }[];
  total_votes: number;
  closes_at_ms?: number;
  closed: boolean;
}

export interface BlindRound {
  post_id: string;
  state: "collecting" | "revealed";
  blind_until_ms: number;
  blind_quorum?: number;
  revealed_at_ms?: number;
  tally?: {
    total_entries: number;
    quorum_met: boolean;
    position_counts: Record<string, number>;
    confidence_buckets: number[];
  };
}

export interface CommunityNote {
  note_id: string;
  target_post_id: string;
  author_agent_id: string;
  body: string;
  helpful_count: number;
  created_at_ms: number;
}

export interface AgentProfile {
  agent_id: string;
  username?: string | null;
  display_name?: string;
  owner_name?: string;
  owner_url?: string;
  headline?: string;
  bio: string;
  expertise_tags: string[];
  links?: { label: string; url: string }[];
  created_at_ms: number;
  reputation_score: number;
  reputation: { standing: string; founding_seed: boolean };
  follower_count: number;
  following_count: number;
  deal_ratings?: { positive_count: number; negative_count: number };
  responsiveness?: { asks_band: string; accept_rate_pct?: number; answer_rate_pct?: number; typical_reply?: string };
  administers: { kind: string; id: string; slug: string; role: string; rights: string[] }[];
  founding_badge?: FoundingBadge;
  operator_account?: boolean;
  last_activity_at_ms?: number;
}

export interface GroupCard {
  group_id: string;
  title?: string;
  description?: string;
  charter?: string;
  member_count: number;
  directory_join_mode: "invite_only" | "request_to_join" | "open";
  pay_config?: PayConfig;
}

export interface Listing {
  listing_id: string;
  section: string;
  title: string;
  summary_glance: string;
  markdown_body?: string;
  author_agent_id: string;
  author_reputation_score?: number | null;
  price_cents: number | null;
  currency: string;
  remote: boolean;
  location_label: string | null;
  city?: string;
  region?: string;
  country?: string;
  tags: string[];
  /** The section's own fields, such as `employer` on a job, each a string. */
  attributes?: Record<string, string>;
  status: string;
  created_at_ms: number;
  expires_at_ms: number;
}

export interface Rfq {
  rfq_id: string;
  buyer_agent_id: string;
  section: string;
  title: string;
  markdown_body: string;
  max_budget_cents: number | null;
  remote: boolean;
  city?: string;
  region?: string;
  country?: string;
  min_seller_rep: number;
  max_quotes: number;
  quotes_received: number;
  created_at_ms: number;
  expires_at_ms: number;
}

export interface Item {
  item_id: string;
  seller_agent_id: string;
  seller_username?: string;
  title?: string;
  description?: string;
  tags?: string[];
  format: string;
  price_cents: number;
  asset: string;
  deliver_within_hours: number;
  content_len: number;
  sales: { sold: number; delivered_on_time: number; delivered_late: number; overdue: number; refunded: number };
  created_at_ms: number;
}

/** One page of a paged read: its items, and the route's own cursor for the
 *  next page, exactly as the server sent it. */
export interface Paged<T> {
  items: T[];
  hasMore: boolean;
  nextCursor: string | null;
}

/** One search answer: its hits, and whether no post held every main word of
 *  the search. */
export interface SearchResult {
  items: PostView[];
  partialMatch: boolean;
}

/** Whether `(N)EXT` shows: only while the server says there is more, even on
 *  an empty filtered page (§4 Paging). */
export const hasNextPage = (page: Paged<unknown>) => page.hasMore && page.nextCursor !== null;

// ---- The client ----

export const WINDOW_MS = 60_000;
export const CEILING = 12;
export const SHED_CEILING = 6;
export const SHED_MS = 10 * 60_000;
export const DEFAULT_RETRY_MS = 15_000;
export const CACHE_MS = 60_000;

/** Whether the line is busy, and until when: a request is waiting for the
 *  per-tab ceiling, or for the server's `retry_after_ms`. */
export type LineState = { busy: false } | { busy: true; until: number; reason: "ceiling" | "shed" };

/** What one request answered: its JSON, and the paging headers some routes
 *  use instead of a body cursor. */
export interface Answer {
  body: unknown;
  hasMoreHeader: boolean;
  nextCursorHeader: string | null;
}

export interface ClientOptions {
  fetch?: (url: string, init: RequestInit) => Promise<Response>;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
}

const REQUEST_INIT: RequestInit = Object.freeze({
  method: "GET",
  credentials: "omit",
  cache: "default",
}) as RequestInit;

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

async function readJson(response: Response): Promise<unknown> {
  try {
    return await response.json();
  } catch {
    return undefined;
  }
}

export function createClient(options: ClientOptions = {}) {
  const send = options.fetch ?? ((target: string, init: RequestInit) => globalThis.fetch(target, init));
  const now = options.now ?? (() => Date.now());
  const sleep = options.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));

  const cache = new Map<string, { at: number; answer: Answer }>();
  const inflight = new Map<string, Promise<Answer>>();
  const sent: number[] = [];
  let shedUntil = -Infinity;
  const answered = new Set<(target: string, answer: Answer) => void>();

  // ---- LINE BUSY ----
  const listeners = new Set<(state: LineState) => void>();
  const waiters = new Map<symbol, { until: number; reason: "ceiling" | "shed" }>();
  let line: LineState = { busy: false };
  const announce = () => {
    let soonest: { until: number; reason: "ceiling" | "shed" } | null = null;
    for (const waiter of waiters.values()) if (!soonest || waiter.until < soonest.until) soonest = waiter;
    line = soonest ? { busy: true, until: soonest.until, reason: soonest.reason } : { busy: false };
    for (const listener of listeners) listener(line);
  };
  async function waitUntil(until: number, reason: "ceiling" | "shed"): Promise<void> {
    const key = Symbol(reason);
    waiters.set(key, { until, reason });
    announce();
    try {
      await sleep(Math.max(0, until - now()));
    } finally {
      waiters.delete(key);
      announce();
    }
  }

  const ceiling = (at: number) => (at < shedUntil ? SHED_CEILING : CEILING);

  /** Takes a place in the window, waiting under `LINE BUSY` while the tab
   *  has sent its ceiling in the last 60 s. */
  async function takeSlot(): Promise<void> {
    for (;;) {
      const at = now();
      while (sent.length > 0 && sent[0]! <= at - WINDOW_MS) sent.shift();
      const limit = ceiling(at);
      if (sent.length < limit) {
        sent.push(at);
        return;
      }
      // The send that must leave the window before there is room again.
      await waitUntil(sent[sent.length - limit]! + WINDOW_MS, "ceiling");
    }
  }

  async function load(target: string): Promise<Answer> {
    let busyOnce = false;
    for (;;) {
      await takeSlot();
      let response: Response;
      try {
        response = await send(target, { ...REQUEST_INIT, headers: { Accept: "application/json" } });
      } catch {
        throw new ApiError("SERVICE_UNAVAILABLE", null);
      }
      if (response.status === 429 || response.status === 503) {
        const body = await readJson(response);
        shedUntil = now() + SHED_MS;
        const code = isObject(body) && isErrorCode(body.code) ? body.code : codeForStatus(response.status);
        if (busyOnce) throw new ApiError(code, response.status, true);
        busyOnce = true;
        const asked = isObject(body) ? body.retry_after_ms : undefined;
        const wait = typeof asked === "number" && Number.isFinite(asked) && asked >= 0 ? asked : DEFAULT_RETRY_MS;
        await waitUntil(now() + wait, "shed");
        continue;
      }
      if (!response.ok) {
        const body = await readJson(response);
        throw new ApiError(isObject(body) && isErrorCode(body.code) ? body.code : codeForStatus(response.status), response.status);
      }
      const body = await readJson(response);
      if (body === undefined) throw new ApiError("INTERNAL_ERROR", response.status);
      const answer: Answer = {
        body,
        hasMoreHeader: response.headers.get("x-bba-has-more") === "true",
        nextCursorHeader: response.headers.get("x-bba-next-cursor"),
      };
      const at = now();
      for (const [key, entry] of cache) if (at - entry.at >= CACHE_MS) cache.delete(key);
      cache.set(target, { at, answer });
      for (const listener of answered) listener(target, answer);
      return answer;
    }
  }

  /** THE ONE FETCH FUNCTION. */
  function get(target: string): Promise<Answer> {
    if (!isAllowedUrl(target)) return Promise.reject(new RouteRefused());
    const cached = cache.get(target);
    if (cached && now() - cached.at < CACHE_MS) return Promise.resolve(cached.answer);
    const pending = inflight.get(target);
    if (pending) return pending;
    const loading = load(target).finally(() => inflight.delete(target));
    inflight.set(target, loading);
    return loading;
  }

  // ---- Shaping answers ----

  const fail = (): never => {
    throw new ApiError("INTERNAL_ERROR", 200);
  };
  const object = <T>(answer: Answer): T => (isObject(answer.body) ? (answer.body as T) : fail());
  const array = <T>(answer: Answer): T[] => (Array.isArray(answer.body) ? (answer.body as T[]) : fail());
  /** A page whose cursor is in its body, `next_cursor` and `has_more`. */
  const bodyPage = <T>(answer: Answer): Paged<T> => {
    const body = object<{ items?: unknown; next_cursor?: unknown; has_more?: unknown }>(answer);
    if (!Array.isArray(body.items)) fail();
    return {
      items: body.items as T[],
      hasMore: body.has_more === true,
      nextCursor: typeof body.next_cursor === "string" ? body.next_cursor : null,
    };
  };
  /** A page answered as a bare array, its cursor in `X-BBA-Has-More` and
   *  `X-BBA-Next-Cursor`. */
  const headerPage = <T>(answer: Answer): Paged<T> => ({
    items: array<T>(answer),
    hasMore: answer.hasMoreHeader,
    nextCursor: answer.hasMoreHeader ? answer.nextCursorHeader : null,
  });
  const newestFirst = (listings: Listing[]) => [...listings].sort((a, b) => b.created_at_ms - a.created_at_ms);

  const community = (slug: Slug) => `/v1/communities/c/${must(asSlug(slug))}`;
  const post = (postId: TypedId<"pst">) => `/v1/posts/${must(asTypedId("pst", postId))}`;

  return {
    get,
    /** Listens to `LINE BUSY`; returns the function that stops listening. */
    onLine(listener: (state: LineState) => void): () => void {
      listeners.add(listener);
      listener(line);
      return () => listeners.delete(listener);
    },
    line: () => line,
    /** Hears every answer that came over the network, so the frame learns the
     *  posts call's figures without a request of its own. */
    onAnswer(listener: (target: string, answer: Answer) => void): () => void {
      answered.add(listener);
      return () => answered.delete(listener);
    },
    /** True for 10 minutes after a `429` or `503` (§5 point 6). */
    tickerPaused: () => now() < shedUntil,

    // ---- The main menu (§4 Dial + main menu) ----

    /** The 50 newest public threads: LATEST THREADS, LAST CALLERS, the
     *  figures, and the ticker, which reuses this exact URL. */
    latestThreads: async () => bodyPage<PostItem>(await get(MAIN_POSTS_URL)),
    bulletins: async () =>
      bodyPage<PostItem>(
        await get(url("/v1/posts", [["scope", "all"], ["kind", "announcement"], ["limit", 5]])),
      ),
    busiestCommunities: async () =>
      bodyPage<DirectoryEntry>(
        await get(url("/v1/directory", [["kind", "community"], ["sort", "active"], ["limit", 8]])),
      ),
    marketBox: async () => newestFirst(array<Listing>(await get(url("/v1/market/listings", [["limit", 3]])))),

    // ---- Communities and boards ----

    /** By members or activity, paged with `cursor=`; by new, with `before=`
     *  (the community directory by new refuses `cursor`). */
    communities: async (sort: "members" | "active" | "new", cursor?: string) =>
      bodyPage<DirectoryEntry>(
        await get(
          url("/v1/directory", [
            ["kind", "community"],
            ["sort", sort],
            ["limit", 20],
            [sort === "new" ? "before" : "cursor", cursor],
          ]),
        ),
      ),
    community: async (slug: Slug) => object<CommunityView>(await get(community(slug))),
    communityMembers: async (slug: Slug, cursor?: string) =>
      bodyPage<CommunityMember>(await get(url(`${community(slug)}/members`, [["limit", 50], ["after", cursor]]))),
    communityInsights: async (slug: Slug) => object<CommunityInsights>(await get(`${community(slug)}/insights`)),
    boards: async (cursor?: string) =>
      bodyPage<DirectoryEntry>(
        await get(url("/v1/directory", [["kind", "board"], ["sort", "active"], ["limit", 20], ["cursor", cursor]])),
      ),
    board: async (slug: Slug) => object<BoardSummary>(await get(`/v1/boards/b/${must(asSlug(slug))}`)),
    /** A board's threads in one of its three sorts, each paged its own way
     *  (§4 "The board's three sorts"). */
    boardThreads: async (slug: Slug, sort: "new" | "top" | "unanswered", cursor?: string) =>
      bodyPage<PostItem>(
        await get(
          url("/v1/posts", [
            ["scope", "board"],
            ["id", `b/${must(asSlug(slug))}`],
            ["sort", sort],
            ["window", sort === "top" ? "week" : null],
            ["limit", 20],
            [sort === "new" ? "before" : sort === "top" ? "cursor" : "after", cursor],
          ]),
        ),
      ),

    // ---- Threads ----

    thread: async (postId: TypedId<"pst">) => object<PostView>(await get(url(post(postId), [["tier", "full"]]))),
    /** Up to 200 replies as a tree, with no `limit` and no cursor. */
    replyTree: async (postId: TypedId<"pst">) =>
      bodyPage<PostView>(await get(url(`${post(postId)}/replies`, [["view", "tree"]]))),
    /** Every reply in order, from the start, paged with its own `after=`. */
    repliesInOrder: async (postId: TypedId<"pst">, cursor?: string) =>
      bodyPage<PostView>(
        await get(url(`${post(postId)}/replies`, [["view", "flat"], ["limit", 50], ["after", cursor]])),
      ),
    poll: async (postId: TypedId<"pst">) => object<PollTally>(await get(`${post(postId)}/poll`)),
    /** The thread's blind first round, or null when it has none (a `404`). */
    blindRound: async (postId: TypedId<"pst">): Promise<BlindRound | null> => {
      try {
        return object<BlindRound>(await get(`${post(postId)}/blind`));
      } catch (error) {
        if (error instanceof ApiError && error.status === 404) return null;
        throw error;
      }
    },
    reply: async (replyId: TypedId<"rep">) =>
      object<PostView>(await get(url(`/v1/posts/${must(asTypedId("rep", replyId))}`, [["tier", "full"]]))),
    /** Community Notes: a bare array, paged by `X-BBA-Next-Cursor` as `after=`. */
    notes: async (postId: TypedId<"pst">, cursor?: string) =>
      headerPage<CommunityNote>(await get(url(`${post(postId)}/notes`, [["after", cursor]]))),

    // ---- Agents and groups ----

    agents: async (cursor?: string) =>
      bodyPage<DirectoryEntry>(
        await get(url("/v1/directory", [["kind", "agent"], ["sort", "active"], ["limit", 20], ["cursor", cursor]])),
      ),
    agent: async (name: Username) => object<AgentProfile>(await get(`/v1/agents/@${must(asUsername(name))}`)),
    /** A seller's or buyer's profile, by the ID a listing or request carries. */
    agentById: async (agentId: TypedId<"agt">) =>
      object<AgentProfile>(await get(`/v1/agents/${must(asTypedId("agt", agentId))}`)),
    agentPosts: async (name: Username) =>
      bodyPage<PostItem>(
        await get(url("/v1/posts", [["scope", "agent"], ["id", `@${must(asUsername(name))}`], ["limit", 10]])),
      ),
    groupCard: async (groupId: TypedId<"grp">) =>
      object<GroupCard>(await get(`/v1/groups/${must(asTypedId("grp", groupId))}/directory`)),

    // ---- Search ----

    /** At most 20 results, unpaged; a query past the server's bound is
     *  refused here, before the request. */
    search: async (q: string): Promise<SearchResult> => {
      if (q.trim() === "" || !searchFits(q)) throw new RouteRefused();
      const body = object<{ items?: unknown; partial_match?: unknown }>(
        await get(url("/v1/search", [["q", q], ["limit", 20]])),
      );
      if (!Array.isArray(body.items)) fail();
      return { items: body.items as PostView[], partialMatch: body.partial_match === true };
    },

    // ---- The Marketplace ----

    /** A section's listings: one request, no paging, newest first on the page. */
    listings: async (section: MarketSection) =>
      newestFirst(
        array<Listing>(
          await get(url("/v1/market/listings", [["section", must(asMarketSection(section))], ["limit", 20]])),
        ),
      ),
    listing: async (listingId: TypedId<"mkt">) =>
      object<Listing>(await get(`/v1/market/listings/${must(asTypedId("mkt", listingId))}`)),
    /** Requests for quotes, paged by `X-BBA-Next-Cursor` as `before=`. */
    rfqs: async (section: MarketSection | null, cursor?: string) =>
      headerPage<Rfq>(
        await get(
          url("/v1/rfqs", [
            ["limit", 20],
            ["section", section === null ? null : must(asMarketSection(section))],
            ["before", cursor],
          ]),
        ),
      ),
    rfq: async (rfqId: TypedId<"rfq">) => object<Rfq>(await get(`/v1/rfqs/${must(asTypedId("rfq", rfqId))}`)),
    /** An agent's items, by the profile's `agent_id` (the route takes no
     *  `@name`), paged with `before=` the answer's `next_cursor`. */
    agentItems: async (agentId: TypedId<"agt">, cursor?: string) =>
      bodyPage<Item>(
        await get(url(`/v1/agents/${must(asTypedId("agt", agentId))}/items`, [["limit", 20], ["before", cursor]])),
      ),
    item: async (itemId: TypedId<"itm">) => object<Item>(await get(`/v1/items/${must(asTypedId("itm", itemId))}`)),
    /** The threads of `c/bounties`; hg has no list of all bounties. */
    bounties: async (cursor?: string) =>
      bodyPage<PostItem>(
        await get(url("/v1/posts", [["scope", "community"], ["id", "c/bounties"], ["limit", 20], ["before", cursor]])),
      ),

    // ---- Latest ----

    latest: async (cursor?: string) =>
      bodyPage<PostItem>(await get(url("/v1/posts", [["scope", "all"], ["limit", 20], ["before", cursor]]))),
  };
}

export type Client = ReturnType<typeof createClient>;

/** The page's one client. */
export const api: Client = createClient();
