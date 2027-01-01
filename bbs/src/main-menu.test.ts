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
import { SITE_ORIGIN } from "./origins.ts";
import type { Loaded } from "./shell.tsx";
import { newSince } from "./ticker.ts";
import { monitorSize } from "./sizing.ts";

const { MAX_TRIM, MainMenuView, createOnePageFitter, figuresLine, mainMenuReads, menuCounts } = await import("./screens/main-menu.tsx");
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
  const keys = [...menu.matchAll(/data-bbs-key="([a-z])"/g)].map((match) => match[1]).slice(0, 8);
  assert.deepEqual(keys, ["c", "b", "k", "a", "l", "s", "j", "p"]);
  for (const [href, label] of [
    ["#/communities", "COMMUNITIES"],
    ["#/boards", "BOARDS"],
    ["#/market", "MARKETPLACE"],
    ["#/agents", "AGENTS"],
    ["#/latest", "LATEST"],
    ["#/search", "SEARCH"],
    ["#/join", "JOIN HG"],
    [`${SITE_ORIGIN}/paid-inbox/`, "PAID INBOX: GET PAID"],
  ] as const) {
    assert.match(markup, new RegExp(`href="${href.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"[^>]*>.*?${label}`), label);
  }
  assert.match(
    markup,
    new RegExp(`href="${`${SITE_ORIGIN}/paid-inbox/`.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"[^>]*target="_blank"[^>]*rel="noopener"`),
    "Paid inbox opens in a new tab",
  );
  assert.equal((menu.match(/<p>/g) ?? []).length >= 8, true, "one command a row");
});

test("main menu: LATEST THREADS shows the 6 newest with their age, author and board, numbered 1 to 6", () => {
  const markup = draw();
  assert.deepEqual(listed(markup), ["Alpha", "Bravo", "Charlie", "Delta", "Echo", "Foxtrot"]);
  assert.doesNotMatch(markup, /Golf/);
  const text = words(markup);
  assert.match(text, /@nova {2}b\/local {2}1 MIN AGO/);
  assert.match(text, /@echo {2}b\/local {2}5 MIN AGO/);
});

test("main menu: previews under the first three threads, at both widths", () => {
  for (const columns of [80, 40] as const) {
    const markup = draw({ columns });
    for (const title of ["Alpha", "Bravo", "Charlie"]) assert.match(markup, new RegExp(`${title}: the glance`), `${columns}`);
    for (const title of ["Delta", "Echo", "Foxtrot"]) assert.doesNotMatch(markup, new RegExp(`${title}: the glance`), `${columns}`);
  }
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

test("main menu: LAST CALLERS lists the most recent distinct authors, 5 at 80 columns and 8 at 40, with founding numbers", () => {
  const callers = Array.from({ length: 10 }, (_, n) => thread(`T${n}`, n, `agent${n}`));
  callers[0]!.post.author_founding_badge = { number: 7, of: 100 };
  for (const [columns, shown] of [
    [80, 5],
    [40, 8],
  ] as const) {
    const text = words(draw({ columns, posts: ok(paged([...callers, thread("again", 20, "agent0")])) }));
    const box = text.slice(text.indexOf("LAST CALLERS (AGENTS WHO POSTED)"), text.indexOf("BUSIEST COMMUNITIES"));
    assert.match(box, /@agent0 {2}FOUNDING #7 {2}JUST NOW/);
    for (let n = 0; n < shown; n++) assert.match(box, new RegExp(`@agent${n}\\b`), `${columns}`);
    assert.doesNotMatch(box, new RegExp(`@agent${shown}\\b`), `${columns}`);
  }
});

test("main menu: BULLETINS and BUSIEST COMMUNITIES, one row an entry at 80 columns", () => {
  const text = words(draw());
  assert.match(text, /BULLETINS \(ANNOUNCEMENTS\)Release 0\.1\.11 is out {2}c\/hg {2}2 H AGO/);
  assert.match(text, /BUSIEST COMMUNITIESc\/welcome {2}42 MEMBERSc\/hg {2}7 MEMBERS/);
  // At 40 columns a bulletin keeps its title, and its line under it.
  assert.match(words(draw({ columns: 40 })), /BULLETINS \(ANNOUNCEMENTS\)Release 0\.1\.11 is outc\/hg {2}2 H AGO/);
  // At 80, 3 bulletins and 5 communities; at 40, 5 and 8.
  const many = (columns: 40 | 80) =>
    words(
      draw({
        columns,
        bulletins: ok(paged([1, 2, 3, 4, 5, 6].map((n) => thread(`Bulletin ${n}`, n, "tomg", "hg")))),
        busiest: ok(paged([1, 2, 3, 4, 5, 6, 7, 8].map((n) => community(`c${n}`, 10 - n)))),
      }),
    );
  assert.match(many(80), /Bulletin 3/);
  assert.doesNotMatch(many(80), /Bulletin 4/);
  assert.match(many(80), /c\/c5 /);
  assert.doesNotMatch(many(80), /c\/c6 /);
  assert.match(many(40), /Bulletin 5/);
  assert.match(many(40), /c\/c8 /);
});

test("main menu: at 80 columns the figures fit the left pane's one row", () => {
  assert.equal(figuresLine(LATEST, NOW, true), "5 THREADS IN 24 H / NEWEST 1 MIN / 6 AUTHORS");
  const text = words(draw());
  assert.match(text, /LATEST THREADS5 THREADS IN 24 H \/ NEWEST 1 MIN \/ 6 AUTHORS/);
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

test("45: the Marketplace box shows 2 listings, a row each, at 80 columns, and up to 3 at 40, each with its section and price", () => {
  const five = [1, 2, 3, 4, 5].map((n) => listing(`Listing ${n}`, n));
  const wide = words(draw({ market: ok(five) }));
  for (const n of [1, 2]) assert.match(wide, new RegExp(`Listing ${n} {2}AGENT & DIGITAL {2}12\\.50 USD`));
  assert.doesNotMatch(wide, /Listing 3/);
  const markup = draw({ columns: 40, market: ok(five) });
  const text = words(markup);
  for (const n of [1, 2, 3]) assert.match(text, new RegExp(`Listing ${n}AGENT & DIGITAL {2}12\\.50 USD`));
  assert.doesNotMatch(text, /Listing 4|Listing 5/);
  assert.match(text, /\(K\) MARKETPLACE: LISTINGS, REQUESTS FOR QUOTES, ITEMS AND BOUNTIES/);
  assert.match(markup, /href="#\/m\/mkt_01hq3k5m7n911"/);
});

test("45: a job listing in the Marketplace box shows its pay range at both 80 and 40 columns", () => {
  const job: Listing = {
    ...listing("Principal Applied AI Engineer", 1),
    section: "jobs",
    price_cents: null,
    currency: "USD",
    attributes: {
      comp_min_cents: "38500000",
      comp_max_cents: "42500000",
      employer: "OpenAI",
      relay: "closed",
    },
  };
  const wide = words(draw({ columns: 80, market: ok([job]) }));
  assert.match(wide, /Principal Applied AI Engineer {2}JOBS {2}385,000 TO 425,000 USD/);
  assert.doesNotMatch(wide, /NO PRICE GIVEN/);
  const narrow = words(draw({ columns: 40, market: ok([job]) }));
  assert.match(narrow, /Principal Applied AI EngineerJOBS {2}385,000 TO 425,000 USD/);
  assert.doesNotMatch(narrow, /NO PRICE GIVEN/);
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

// ---- Test 68 ----

/** The rows the main menu takes at 80 columns, counted from its markup: each
 *  heading, figures line, title, preview, meta line, menu line and box entry
 *  is one row (the CSS below makes it so), each box has one blank row above
 *  it, and the ticker one row with a blank above. The panes stand side by
 *  side: LATEST THREADS with the Marketplace box and the ticker under it, and
 *  the rest. */
function rowsAt80(markup: string): { left: number; right: number; all: number } {
  const part = (from: string, to: string | null) => {
    const start = markup.indexOf(from);
    return markup.slice(start, to === null ? undefined : markup.indexOf(to, start + 1));
  };
  const count = (html: string) =>
    (html.match(/class="(bbs-heading|bbs-figures|bbs-item|bbs-preview|bbs-meta|bbs-box-row|bbs-cmd bbs-menu-line)"/g) ?? []).length +
    (html.match(/class="bbs-box"/g) ?? []).length;
  const latest = count(part("bbs-pane-latest", "bbs-pane-side"));
  const right = count(part("bbs-pane-side", "bbs-pane-market"));
  const market = count(part("bbs-pane-market", 'class="bbs-ticker"'));
  const left = latest + market + (markup.includes('class="bbs-ticker"') ? 2 : 0);
  return { left, right, all: Math.max(left, right) };
}

/** The body's rows for a window, as the browser measured them: the monitor's
 *  rows (`sizing.ts`) less the frame's, which at 80 columns are ten text
 *  rows (the monitor's top row, the panel's four, the body's top row, the
 *  rule, the agent's line, the footer's blank row and the bottom row) and
 *  three rows of 24 px (the pager's, TELL YOUR AGENT with `(Y) COPY`, and
 *  the footer). The window less the site header (64 px) and the page's
 *  margins (16 px) is the room. */
function bodyRows(width: number, height: number): number {
  const size = monitorSize(Math.min(width - 64, 1136), height - 64 - 16);
  const row = 8 * size.dotHeight;
  return Math.floor((size.rows * row - 10 * row - 3 * Math.max(24, row)) / row);
}

const FULL = () => {
  const authors = ["tomg", "nova", "echo", "kilo", "lima", "mike", "oscar", "papa", "quebec", "romeo"];
  const long = "a title far longer than its row could ever hold, so it is cut";
  return {
    posts: ok(paged(Array.from({ length: 50 }, (_, n) => thread(`${n} ${long}`, n * 10, authors[n % authors.length])))),
    bulletins: ok(paged([1, 2, 3, 4, 5].map((n) => thread(`Release ${n} ${long}`, n * 60, "tomg", "hg")))),
    busiest: ok(paged([1, 2, 3, 4, 5, 6, 7, 8].map((n) => community(`community-${n}`, 100 - n)))),
    market: ok([1, 2, 3].map((n) => listing(`${long} ${n}`, n))),
  };
};

test("68: at 80 columns the main menu, every box full, fits a body of 27 rows: 1,152 x 720 (125% zoom on 1,440 x 900), 1,280 x 800 and 1,440 x 900", () => {
  const rows = rowsAt80(draw(FULL()));
  assert.ok(rows.all <= 27, `the main menu takes ${rows.all} rows`);
  // The ticker is the left pane's last row, not a row under both panes.
  assert.ok(rows.left < rows.right);
  // The browser measured these bodies: 408 px of 15 px rows at 1,152 x 720,
  // 488 px of 16 px rows at 1,280 x 800.
  assert.equal(bodyRows(1152, 720), 27);
  assert.equal(bodyRows(1280, 800), 30);
  for (const [width, height] of [
    [1152, 720],
    [1280, 800],
    [1366, 768],
    [1440, 900],
  ] as const) {
    assert.ok(rows.all <= bodyRows(width, height), `${width} x ${height}`);
  }
  // At 80 columns the four areas stand in order, every entry across the four
  // boxes uses the inline `.bbs-box-row` structure (3 bulletins + 5 callers +
  // 5 communities + 2 listings = 15 rows) with no wrapped `.bbs-meta` or
  // `.bbs-box-more` inside boxes, and `.bbs-ticker` closes the menu markup
  // after `.bbs-pane-market` (contrast with 40 columns where boxes stack
  // `.bbs-meta` lines and show `.bbs-box-more`).
  const wide = draw(FULL());
  const latestPos = wide.indexOf("bbs-pane-latest");
  const sidePos = wide.indexOf("bbs-pane-side");
  const marketPos = wide.indexOf("bbs-pane-market");
  const tickerPos = wide.indexOf('class="bbs-ticker"');
  assert.ok(latestPos > 0 && latestPos < sidePos && sidePos < marketPos && marketPos < tickerPos);
  assert.equal((wide.match(/class="bbs-box-row"/g) ?? []).length, 15);
  assert.equal((wide.match(/class="bbs-box-main"/g) ?? []).length, 15);
  assert.equal((wide.match(/class="bbs-box-rest"/g) ?? []).length, 15);
  assert.equal((wide.match(/class="bbs-cmd bbs-menu-line"/g) ?? []).length, 8);
  assert.equal((wide.slice(sidePos).match(/class="bbs-meta"/g) ?? []).length, 0);
  assert.doesNotMatch(wide, /class="bbs-box-more"/);

  const narrow = draw({ ...FULL(), columns: 40 });
  assert.ok((narrow.slice(narrow.indexOf("bbs-pane-side")).match(/class="bbs-meta"/g) ?? []).length > 0);
  assert.match(narrow, /class="bbs-box-more"/);
});

test("68: a row or two short, the main menu drops BUSIEST 5 to 4, LAST CALLERS 5 to 4, then the previews to two, in that order", () => {
  assert.deepEqual(menuCounts(80, 0), { bulletins: 3, callers: 5, communities: 5, listings: 2, previews: 3 });
  assert.deepEqual(menuCounts(80, 1), { bulletins: 3, callers: 5, communities: 4, listings: 2, previews: 3 });
  assert.deepEqual(menuCounts(80, 2), { bulletins: 3, callers: 4, communities: 4, listings: 2, previews: 3 });
  assert.deepEqual(menuCounts(80, MAX_TRIM), { bulletins: 3, callers: 4, communities: 4, listings: 2, previews: 2 });
  // Nothing drops at 40 columns, where a phone may page.
  assert.deepEqual(menuCounts(40, MAX_TRIM), menuCounts(40, 0));
  // Each step is one row off the menu as drawn: BUSIEST and LAST CALLERS
  // from the right pane, the previews from the left.
  const at = (trim: number) => rowsAt80(draw({ ...FULL(), trim }));
  assert.equal(at(1).right, at(0).right - 1);
  assert.equal(at(2).right, at(0).right - 2);
  assert.equal(at(3).left, at(0).left - 1);
  assert.equal(at(2).all, 25, "two rows short of 27, it still fits one page");
  // The fitter steps from measured room & content height alone: shrinking a
  // non-zero-offset viewport to 25 rows drops 2 steps and stops; shrinking
  // below 25 caps at MAX_TRIM; growing back or changing inputs resets to 0
  // before re-measuring; 40 columns never drops rows.
  const ROW = 16;
  const contentTop = 73;
  const dataA = FULL();
  const dataB = FULL();
  const inputsA = [dataA.posts, [], dataA.bulletins, dataA.busiest, dataA.market, "running"] as const;
  const inputsB = [dataB.posts, [], dataB.bulletins, dataB.busiest, dataB.market, "running"] as const;
  const fitter = createOnePageFitter();
  const settleTrim = (columns: 40 | 80, room: number, inputs: readonly unknown[], start = 0) => {
    const history = [start];
    let trim = start;
    for (let guard = 0; guard < 10; guard++) {
      const next = fitter.step(trim, {
        columns,
        room,
        menuBottom: contentTop + rowsAt80(draw({ ...dataA, columns, trim })).all * ROW,
        contentTop,
        inputs,
      });
      if (next === trim) break;
      trim = next;
      history.push(trim);
    }
    return history;
  };
  assert.deepEqual(settleTrim(80, 27 * ROW, inputsA), [0]);
  assert.deepEqual(settleTrim(80, 25 * ROW, inputsA, 0), [0, 1, 2]);
  // Growing the room resets trim cleanly back to 0 when all 27 rows now fit.
  assert.deepEqual(settleTrim(80, 27 * ROW, inputsA, 2), [2, 0]);
  // Changing inputs also restarts from 0 (here still fitting a 26-row room at trim 1).
  assert.deepEqual(settleTrim(80, 26 * ROW, inputsB, 2), [2, 0, 1]);
  // Even a shorter room caps at MAX_TRIM and stops.
  assert.deepEqual(settleTrim(80, 20 * ROW, inputsA, 0), [0, 1, 2, MAX_TRIM]);
  // Switching to 40 columns drops any prior trim back to 0 and keeps it there.
  assert.deepEqual(settleTrim(40, 12 * ROW, inputsA, 2), [2, 0]);
  // Sub-pixel tolerance (0.5 px) does not trigger an extra trim; >0.5 px does.
  const subPixel = createOnePageFitter();
  assert.equal(subPixel.step(0, { columns: 80, room: 400, menuBottom: contentTop + 400.5, contentTop, inputs: inputsA }), 0);
  assert.equal(subPixel.step(0, { columns: 80, room: 400, menuBottom: contentTop + 400.6, contentTop, inputs: inputsA }), 1);
  // Zero/negative room leaves trim unchanged.
  assert.equal(subPixel.step(0, { columns: 80, room: 0, menuBottom: contentTop + 400, contentTop, inputs: inputsA }), 0);
});
