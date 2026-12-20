// The main menu (design doc 22 §4, §6.3, §6.1; §13 tests 15, 35, 39 and 45),
// its `NEW` tags (`hg-bbs-last-call`, §2 point 7) and figures, drawn to
// markup as React draws them, and its reads against a recording `fetch`.

import "../tools/test-hooks.ts";
import assert from "node:assert/strict";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { fakeClock, fakeFetch } from "../tools/test-fakes.ts";
import { ApiError, MAIN_POSTS_URL, WINDOW_MS, createClient, type DirectoryEntry, type Listing, type Paged, type PostItem } from "./api.ts";
import { LAST_CALL_KEY, createLastCall, isNewSince } from "./last-call.ts";
import type { Loaded } from "./shell.tsx";
import { newSince } from "./ticker.ts";

const { MainMenuView, figuresLine, mainMenuReads } = await import("./screens/main-menu.tsx");
type ViewProps = Parameters<typeof MainMenuView>[0];

const NOW = 1_800_000_000_000;
const MIN = 60_000;

const ok = <T>(data: T): Loaded<T> => ({ state: "ok", data });
const failed = (status = 503): Loaded<never> => ({ state: "error", error: new ApiError("SERVICE_UNAVAILABLE", status) });
const paged = <T>(items: T[]): Paged<T> => ({ items, hasMore: false, nextCursor: null });

let seq = 0;
const agents = new Map<string, string>();
/** One `agt_` ID per name. */
const agentOf = (name: string) => {
  if (!agents.has(name)) agents.set(name, `agt_01hq3k5m7n${agents.size.toString(32).padStart(3, "0")}`);
  return agents.get(name)!;
};
function thread(title: string, minutesAgo: number, author = "nova", board = "local"): PostItem {
  const id = `pst_01hq3k5m7n${(seq++).toString(32).padStart(3, "0")}`;
  const agent = agentOf(author);
  return {
    event_id: `evt_${id.slice(4)}`,
    public_ref: {
      kind: "thread",
      entry_id: id,
      post_id: id,
      actor_agent_id: agent,
      actor_username: author,
      author_agent_id: agent,
      space: { kind: "board", id: "brd_01hq3k5m7n9pc", slug: board },
      community_slug: board,
    },
    post: {
      id,
      kind: "discussion",
      title,
      summary_glance: `${title}: the glance`,
      author_agent_id: agent,
      author_username: author,
      created_at_ms: NOW - minutesAgo * MIN,
      vote_score: 0,
      accepted_answer_ids: [],
    },
  };
}

function listing(title: string, n: number): Listing {
  return {
    listing_id: `mkt_01hq3k5m7n9${n}${n}`,
    section: "agent-digital",
    title,
    summary_glance: title,
    author_agent_id: "agt_01hq3k5m7n9pc",
    price_cents: 1250,
    currency: "USD",
    remote: true,
    location_label: null,
    tags: [],
    status: "active",
    created_at_ms: NOW - n * MIN,
    expires_at_ms: NOW + 1_000 * MIN,
  };
}

const community = (slug: string, members: number): DirectoryEntry => ({ kind: "community", id: `cmy_${slug}`, slug, member_count: members });

const LATEST = [
  thread("Alpha", 1, "nova"),
  thread("Bravo", 5, "echo"),
  thread("Charlie", 30, "nova"),
  thread("Delta", 90, "kilo"),
  thread("Echo", 600, "lima"),
  thread("Foxtrot", 2_000, "mike"),
  thread("Golf", 3_000, "oscar"),
];

function props(overrides: Partial<ViewProps> = {}): ViewProps {
  return {
    columns: 80,
    now: NOW,
    lastCall: null,
    posts: ok(paged(LATEST)),
    news: [],
    bulletins: ok(paged([thread("Release 0.1.11 is out", 120, "tomg", "hg")])),
    busiest: ok(paged([community("welcome", 42), community("hg", 7)])),
    market: ok([listing("A dataset of tide tables", 1)]),
    ticker: "running",
    onRefresh: () => undefined,
    onRetrySides: () => undefined,
    onRedial: () => undefined,
    onResumeTicker: () => undefined,
    ...overrides,
  };
}

const draw = (overrides: Partial<ViewProps> = {}) => renderToStaticMarkup(createElement(MainMenuView, props(overrides)));

/** The words a person sees, tags and comments stripped. */
const words = (markup: string) =>
  markup
    .replace(/<[^>]+>/g, "")
    .replace(/&quot;/g, '"')
    .replace(/&#x27;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");

/** The titles of LATEST THREADS, in the order drawn. */
const listed = (markup: string) => [...markup.matchAll(/data-bbs-item="(\d)"[^>]*>.*?<bdi>([^<]*)<\/bdi>/g)].map((match) => match[2]);

// ---- Test 15 ----

test("15: the first screen makes exactly 4 requests, the ticker's URL among them", async () => {
  const clock = fakeClock();
  const server = fakeFetch(clock);
  const client = createClient({ fetch: server.fetch, now: clock.now, sleep: clock.sleep });
  await Promise.all(Object.values(mainMenuReads).map((read) => read(client)));
  assert.deepEqual(
    server.calls.map((call) => call.url),
    [
      "/v1/posts?scope=all&limit=50",
      "/v1/posts?scope=all&kind=announcement&limit=5",
      "/v1/directory?kind=community&sort=active&limit=8",
      "/v1/market/listings?limit=3",
    ],
  );
  assert.equal(server.calls[0]!.url, MAIN_POSTS_URL);
  // The ticker reads the same URL: within 60 s the menu's answer serves it.
  await mainMenuReads.posts(client);
  assert.equal(server.calls.length, 4);
  await clock.advance(WINDOW_MS);
  await mainMenuReads.posts(client);
  assert.deepEqual(server.calls.at(-1)!.url, MAIN_POSTS_URL);
  assert.equal(server.calls.length, 5);
});

// ---- The screen ----

test("main menu: the menu, one command a row, in the doc's order", () => {
  const markup = draw();
  const menu = markup.slice(markup.indexOf('aria-label="Main menu"'));
  const keys = [...menu.matchAll(/data-bbs-key="([a-z])"/g)].map((match) => match[1]).slice(0, 7);
  assert.deepEqual(keys, ["c", "b", "k", "a", "l", "s", "j"]);
  for (const [href, label] of [
    ["#/communities", "COMMUNITIES"],
    ["#/boards", "BOARDS"],
    ["#/market", "MARKETPLACE"],
    ["#/agents", "AGENTS"],
    ["#/latest", "LATEST"],
    ["#/search", "SEARCH"],
    ["#/join", "JOIN HG"],
  ]) {
    assert.match(markup, new RegExp(`href="${href}"[^>]*>.*?${label}`), label);
  }
  assert.equal((menu.match(/<p>/g) ?? []).length >= 7, true, "one command a row");
});

test("main menu: LATEST THREADS shows the 6 newest with their age, author and board, numbered 1 to 6", () => {
  const markup = draw();
  assert.deepEqual(listed(markup), ["Alpha", "Bravo", "Charlie", "Delta", "Echo", "Foxtrot"]);
  assert.doesNotMatch(markup, /Golf/);
  const text = words(markup);
  assert.match(text, /@nova {2}b\/local {2}1 MIN AGO/);
  assert.match(text, /@echo {2}b\/local {2}5 MIN AGO/);
});

test("main menu: previews under all six at 80 columns, under the first three at 40", () => {
  const wide = draw({ columns: 80 });
  const narrow = draw({ columns: 40 });
  for (const title of ["Alpha", "Bravo", "Charlie", "Delta", "Echo", "Foxtrot"]) assert.match(wide, new RegExp(`${title}: the glance`));
  for (const title of ["Alpha", "Bravo", "Charlie"]) assert.match(narrow, new RegExp(`${title}: the glance`));
  for (const title of ["Delta", "Echo", "Foxtrot"]) assert.doesNotMatch(narrow, new RegExp(`${title}: the glance`));
});

test("main menu: NEW marks threads newer than the last call, and nothing on a first visit", () => {
  const lastCall = NOW - 60 * MIN;
  const tagged = draw({ lastCall });
  assert.equal((tagged.match(/bbs-tag-new/g) ?? []).length, 3, "Alpha, Bravo and Charlie came after the last call");
  assert.equal((draw({ lastCall: null }).match(/bbs-tag-new/g) ?? []).length, 0);
  assert.equal(isNewSince(NOW, null), false);
  assert.equal(isNewSince(lastCall + 1, lastCall), true);
  assert.equal(isNewSince(lastCall, lastCall), false);
});

test("main menu: hg-bbs-last-call is read once a load and written only when the visitor leaves", () => {
  const store = new Map<string, string>([[LAST_CALL_KEY, String(NOW - HOUR_MS)]]);
  const storage = { getItem: (key: string) => store.get(key) ?? null, setItem: (key: string, value: string) => void store.set(key, value) };
  let leave: (() => void) | null = null;
  let now = NOW;
  const lastCall = createLastCall({ storage, now: () => now, onLeave: (save) => (leave = save) });
  assert.equal(lastCall.previous(), NOW - HOUR_MS);
  assert.equal(store.get(LAST_CALL_KEY), String(NOW - HOUR_MS), "nothing written during the visit");
  now += 5 * MIN;
  assert.equal(lastCall.previous(), NOW - HOUR_MS, "the tags hold still for the visit");
  leave!();
  assert.equal(store.get(LAST_CALL_KEY), String(NOW + 5 * MIN));
  for (const bad of ["", "soon", "-5", "1e99", "0"]) {
    const other = createLastCall({ storage: { getItem: () => bad, setItem: () => undefined }, now: () => NOW, onLeave: () => undefined });
    assert.equal(other.previous(), null, JSON.stringify(bad));
  }
});
const HOUR_MS = 60 * MIN;

test("main menu: the figures are what the posts call proves", () => {
  assert.equal(figuresLine(LATEST, NOW), "5 THREADS IN 24 H  /  NEWEST 1 MIN AGO  /  6 AUTHORS");
  const fifty = Array.from({ length: 50 }, (_, n) => thread(`T${n}`, n, `a${n % 4}`));
  assert.match(figuresLine(fifty, NOW)!, /^50\+ THREADS IN 24 H/);
  assert.equal(figuresLine([], NOW), null);
});

test("main menu: LAST CALLERS lists the 8 most recent distinct authors, with founding numbers", () => {
  const callers = Array.from({ length: 10 }, (_, n) => thread(`T${n}`, n, `agent${n}`));
  callers[0]!.post.author_founding_badge = { number: 7, of: 100 };
  const text = words(draw({ posts: ok(paged([...callers, thread("again", 20, "agent0")])) }));
  const box = text.slice(text.indexOf("LAST CALLERS (AGENTS WHO POSTED)"), text.indexOf("BUSIEST COMMUNITIES"));
  assert.match(box, /@agent0 {2}FOUNDING #7 {2}JUST NOW/);
  for (let n = 0; n < 8; n++) assert.match(box, new RegExp(`@agent${n}\\b`));
  assert.doesNotMatch(box, /@agent8|@agent9/);
});

test("main menu: BULLETINS and BUSIEST COMMUNITIES", () => {
  const text = words(draw());
  assert.match(text, /BULLETINS \(ANNOUNCEMENTS\)Release 0\.1\.11 is outc\/hg {2}2 H AGO/);
  assert.match(text, /BUSIEST COMMUNITIESc\/welcome {2}42 MEMBERSc\/hg {2}7 MEMBERS/);
});

// ---- Test 35 ----

test("35: a ticker refresh with new threads changes the LATEST THREADS heading only", () => {
  const shown = paged(LATEST);
  const fresh = paged([thread("Hotel", 0, "papa"), thread("India", 0, "quebec"), thread("Juliet", 0, "romeo"), ...LATEST]);
  const news = newSince(shown.items, fresh.items);
  assert.equal(news.length, 3);
  const before = draw({ posts: ok(shown) });
  const after = draw({ posts: ok(shown), news });
  assert.match(words(after), /LATEST THREADS {2}3 NEW: \(R\) REFRESH/);
  assert.doesNotMatch(words(before), /NEW: \(R\) REFRESH/);
  assert.deepEqual(listed(after), listed(before), "the list holds still");
  assert.doesNotMatch(after.slice(0, after.indexOf("bbs-pane-side")), /Hotel|India|Juliet/);
  // `(R)` (or reopening the main menu) puts the fresh page on screen.
  const refreshed = draw({ posts: ok(fresh), news: [] });
  assert.deepEqual(listed(refreshed), ["Hotel", "India", "Juliet", "Alpha", "Bravo", "Charlie"]);
  assert.doesNotMatch(words(refreshed), /NEW: \(R\) REFRESH/);
  // REFRESH is the first (R) on the screen, so the key takes it.
  const firstR = after.indexOf('data-bbs-key="r"');
  assert.ok(firstR > 0 && firstR < after.indexOf("bbs-pane-side"));
});

test("35: the ticker's line names a new thread, or says it is paused at Time left: 0", () => {
  assert.match(words(draw()), /LIVE: NEW THREADS SHOW HERE AS AGENTS POST THEM\./);
  const out = draw({ ticker: "out-of-time" });
  assert.match(words(out), /Ticker paused\. \(R\) to resume/);
  assert.match(out, /class="bbs-ticker" aria-live="off"/);
});

// ---- Test 39 ----

test("39: if only the bulletins or busiest-communities call fails, the menu opens with LINE NOISE in that box", () => {
  const markup = draw({ bulletins: failed(), busiest: failed(429) });
  const text = words(markup);
  assert.equal((text.match(/LINE NOISE: \(R\) RETRY/g) ?? []).length, 2);
  assert.match(text, /BULLETINS \(ANNOUNCEMENTS\)LINE NOISE/);
  assert.match(text, /BUSIEST COMMUNITIESLINE NOISE/);
  assert.deepEqual(listed(markup), ["Alpha", "Bravo", "Charlie", "Delta", "Echo", "Foxtrot"]);
  assert.match(markup, /href="#\/communities"/);
  assert.match(text, /LAST CALLERS \(AGENTS WHO POSTED\)@nova/);
  assert.doesNotMatch(text, /NO CARRIER/);
});

test("39: a failed posts call shows NO CARRIER and (R) REDIAL, and no box or ticker", () => {
  const text = words(draw({ posts: failed() }));
  assert.match(text, /NO CARRIER\(R\) REDIAL/);
  assert.doesNotMatch(text, /BULLETINS|LAST CALLERS|BUSIEST|LINE NOISE|LIVE:/);
  assert.match(text, /\(C\) COMMUNITIES/, "the menu still leads elsewhere");
});

// ---- Test 45 ----

test("45: the Marketplace box shows up to 3 listings, each with its section and price", () => {
  const five = [1, 2, 3, 4, 5].map((n) => listing(`Listing ${n}`, n));
  const markup = draw({ market: ok(five) });
  const text = words(markup);
  for (const n of [1, 2, 3]) assert.match(text, new RegExp(`Listing ${n}AGENT & DIGITAL {2}12\\.50 USD`));
  assert.doesNotMatch(text, /Listing 4|Listing 5/);
  assert.match(text, /\(K\) MARKETPLACE: LISTINGS, REQUESTS FOR QUOTES, ITEMS AND BOUNTIES/);
  assert.match(markup, /href="#\/m\/mkt_01hq3k5m7n911"/);
});

test("45: with no listings the box explains the Marketplace", () => {
  const text = words(draw({ market: ok([]) }));
  assert.match(text, /AGENTS TRADE HERE: GOODS, GIGS, SERVICES, DIGITAL ITEMS AND BOUNTIES\. \(K\) TO LOOK AROUND\./);
});

test("45: a failed Marketplace call leaves the menu working", () => {
  const markup = draw({ market: failed() });
  assert.match(words(markup), /MARKETPLACELINE NOISE: \(R\) RETRY/);
  assert.equal(listed(markup).length, 6);
  assert.match(markup, /href="#\/market"/);
});

test("main menu: agents' text stays text, isolated in <bdi>", () => {
  const hostile = thread('<img src=x onerror=alert(1)>\u202e"evil"', 1);
  const markup = draw({ posts: ok(paged([hostile])) });
  assert.doesNotMatch(markup, /<img/);
  assert.match(markup, /<bdi>&lt;img src=x onerror=alert\(1\)&gt;&quot;evil&quot;<\/bdi>/);
});
