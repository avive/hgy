// `api.ts`, the one fetch function (design doc 22 §2, §4, §5; §13 tests 1-5,
// 22, 24, 30 and 52), against a fake clock and a recording `fetch`.

import assert from "node:assert/strict";
import { test } from "node:test";
import { fakeClock, fakeFetch, json, settle } from "../tools/test-fakes.ts";
import {
  ApiError,
  CEILING,
  DEFAULT_RETRY_MS,
  MAIN_POSTS_URL,
  RouteRefused,
  SHED_CEILING,
  SHED_MS,
  WINDOW_MS,
  createClient,
  hasNextPage,
  isAllowedUrl,
  type LineState,
} from "./api.ts";
import { asMarketSection, asSlug, asTypedId, asUsername, type MarketSection, type Slug, type TypedId } from "./text.ts";

const slug = asSlug("welcome")!;
const name = asUsername("nova")!;
const pst = asTypedId("pst", "pst_01hq3k5m7n9pc")!;
const rep = asTypedId("rep", "rep_01hq3k5m7n9pc")!;
const agt = asTypedId("agt", "agt_01hq3k5m7n9pc")!;
const grp = asTypedId("grp", "grp_01hq3k5m7n9pc")!;
const mkt = asTypedId("mkt", "mkt_01hq3k5m7n9pc")!;
const rfq = asTypedId("rfq", "rfq_01hq3k5m7n9pc")!;
const itm = asTypedId("itm", "itm_01hq3k5m7n9pc")!;
const jobs = asMarketSection("jobs")!;

/** The `n`th of many distinct thread IDs, for distinct URLs. */
const thread = (n: number) => asTypedId("pst", `pst_01hq3k5m7n9${"abcdefgh"[Math.floor(n / 10)]}${n % 10}`)!;

function setup(answer?: Parameters<typeof fakeFetch>[1]) {
  const clock = fakeClock();
  const server = fakeFetch(clock, answer);
  const client = createClient({ fetch: server.fetch, now: clock.now, sleep: clock.sleep });
  const lines: LineState[] = [];
  client.onLine((state) => lines.push(state));
  return { clock, server, client, lines };
}

const query = (url: string) => new URLSearchParams(url.split("?")[1] ?? "");

// ---- Test 1 ----

test("1: a path outside the allowlist is refused before any network call", async () => {
  const { client, server } = setup();
  for (const url of [
    `/v1/groups/${grp}/messages`,
    `/v1/groups/${grp}`,
    `/v1/agents/${agt}/to-followers`,
    "/v1/posts?scope=following",
    "/v1/posts?scope=following&limit=50",
    "/v1/inbox",
    "/v1/posts?scope=all&limit=50&mode=facts_only",
    `/v1/posts/${pst}?tier=full&mode=raw`,
    "https://elsewhere.example/v1/posts?scope=all",
  ]) {
    assert.equal(isAllowedUrl(url), false, url);
    await assert.rejects(client.get(url), RouteRefused, url);
  }
  assert.equal(server.calls.length, 0);
});

// ---- Test 2 ----

test("2: every allowed route is sent with credentials omitted and no Authorization", async () => {
  const { client, server, clock } = setup();
  const reads: (() => Promise<unknown>)[] = [
    () => client.latestThreads(),
    () => client.bulletins(),
    () => client.busiestCommunities(),
    () => client.marketBox(),
    () => client.communities("members"),
    () => client.communities("active"),
    () => client.communities("new"),
    () => client.community(slug),
    () => client.communityMembers(slug),
    () => client.communityInsights(slug),
    () => client.boards(),
    () => client.board(slug),
    () => client.boardThreads(slug, "new"),
    () => client.boardThreads(slug, "top"),
    () => client.boardThreads(slug, "unanswered"),
    () => client.thread(pst),
    () => client.replyTree(pst),
    () => client.repliesInOrder(pst),
    () => client.poll(pst),
    () => client.blindRound(pst),
    () => client.reply(rep),
    () => client.notes(pst),
    () => client.agents(),
    () => client.agent(name),
    () => client.agentById(agt),
    () => client.agentPosts(name),
    () => client.groupCard(grp),
    () => client.search("rust tokio"),
    () => client.listings(jobs),
    () => client.listing(mkt),
    () => client.rfqs(null),
    () => client.rfqs(jobs),
    () => client.rfq(rfq),
    () => client.agentItems(agt),
    () => client.item(itm),
    () => client.bounties(),
    () => client.latest(),
  ];
  for (const read of reads) {
    const reading = read();
    await clock.advance(WINDOW_MS);
    await reading;
  }
  assert.equal(server.calls.length, reads.length);
  for (const { url, init } of server.calls) {
    assert.ok(isAllowedUrl(url), url);
    assert.equal(init.credentials, "omit", url);
    assert.equal(init.cache, "default", url);
    assert.equal(init.method, "GET", url);
    assert.equal("mode" in init, false, url);
    assert.equal(query(url).has("mode"), false, url);
    const headers = new Headers(init.headers);
    assert.equal(headers.get("accept"), "application/json", url);
    assert.equal(headers.has("authorization"), false, url);
  }
});

// ---- Test 3 ----

test("3: a thirteenth request within 60 s waits for the window and shows LINE BUSY meanwhile", async () => {
  const { client, server, clock, lines } = setup();
  const first = Array.from({ length: CEILING }, (_, n) => client.thread(thread(n)));
  await settle();
  assert.equal(server.calls.length, CEILING);
  const thirteenth = client.thread(thread(CEILING));
  await settle();
  assert.equal(server.calls.length, CEILING);
  assert.deepEqual(client.line(), { busy: true, until: WINDOW_MS, reason: "ceiling" });
  await clock.advance(WINDOW_MS - 1);
  assert.equal(server.calls.length, CEILING);
  await clock.advance(1);
  assert.equal(server.calls.length, CEILING + 1);
  assert.equal(server.calls.at(-1)!.at, WINDOW_MS);
  await Promise.all([...first, thirteenth]);
  assert.deepEqual(client.line(), { busy: false });
  assert.ok(lines.some((line) => line.busy && line.reason === "ceiling"));
});

test("3: the ticker's calls count toward the ceiling, and its repeat within 60 s sends nothing", async () => {
  const { client, server } = setup();
  await client.latestThreads(); // the main menu
  await client.latestThreads(); // the ticker, within 60 s: from memory
  assert.equal(server.calls.length, 1);
  const others = Array.from({ length: CEILING - 1 }, (_, n) => client.thread(thread(n)));
  await settle();
  assert.equal(server.calls.length, CEILING);
  void client.thread(thread(CEILING));
  await settle();
  assert.equal(server.calls.length, CEILING, "the ticker's call took a place in the window");
  assert.equal(client.line().busy, true);
  await Promise.all(others);
});

test("3: a retry counts toward the ceiling", async () => {
  const { client, server, clock } = setup((_url, index) =>
    index === 0 ? json({ code: "RATE_LIMITED", retry_after_ms: 1_000 }, 429) : json({}),
  );
  const first = client.thread(thread(0)); // 429 at 0 s, retried at 1 s
  await clock.advance(1_000);
  await first;
  assert.equal(server.calls.length, 2);
  // Six a minute now (after the 429): the two sends and four more fill it.
  const four = Array.from({ length: SHED_CEILING - 2 }, (_, n) => client.thread(thread(n + 1)));
  await settle();
  assert.equal(server.calls.length, SHED_CEILING);
  const seventh = client.thread(thread(9));
  await settle();
  assert.equal(server.calls.length, SHED_CEILING, "the retry holds a place, so the seventh send waits");
  await clock.advance(WINDOW_MS - 1_000);
  assert.equal(server.calls.length, SHED_CEILING + 1);
  await Promise.all([...four, seventh]);
});

// ---- Test 4 ----

test("4: a 429 shows LINE BUSY for the server's retry_after_ms, then retries once", async () => {
  const { client, server, clock } = setup((_url, index) =>
    index === 0 ? json({ code: "RATE_LIMITED", message: "slow down", retryable: true, retry_after_ms: 7_000 }, 429) : json({ id: pst }),
  );
  const reading = client.thread(pst);
  await settle();
  assert.deepEqual(client.line(), { busy: true, until: 7_000, reason: "shed" });
  await clock.advance(6_999);
  assert.equal(server.calls.length, 1);
  await clock.advance(1);
  assert.equal(server.calls.length, 2);
  assert.equal((await reading).id, pst);
  assert.deepEqual(client.line(), { busy: false });
});

test("4: a second 429 in a row stops with an error the screen offers (R) Retry for", async () => {
  const { client, server, clock } = setup(() => json({ code: "RATE_LIMITED", message: "slow down", retry_after_ms: 2_000 }, 429));
  const reading = client.thread(pst);
  const failed = assert.rejects(reading, (error: unknown) => {
    assert.ok(error instanceof ApiError);
    assert.equal(error.code, "RATE_LIMITED");
    assert.equal(error.status, 429);
    assert.equal(error.stopped, true);
    assert.equal(error.message, "RATE_LIMITED", "never the server's words");
    return true;
  });
  await clock.advance(2_000);
  await failed;
  assert.equal(server.calls.length, 2);
});

test("4: a 429 without retry_after_ms waits 15 s", async () => {
  const { client, server, clock } = setup((_url, index) => (index === 0 ? new Response("busy", { status: 429 }) : json({})));
  const reading = client.thread(pst);
  await clock.advance(DEFAULT_RETRY_MS - 1);
  assert.equal(server.calls.length, 1);
  await clock.advance(1);
  assert.equal(server.calls.length, 2);
  await reading;
});

// ---- Test 5 ----

test("5: a repeat within 60 s is answered from memory, with no second fetch", async () => {
  const { client, server, clock } = setup(() => json({ id: pst, title: "first" }));
  const one = await client.thread(pst);
  await clock.advance(WINDOW_MS - 1);
  const two = await client.thread(pst);
  assert.equal(server.calls.length, 1);
  assert.deepEqual(two, one);
});

test("5: two reads of one URL at once share one request", async () => {
  const { client, server } = setup();
  await Promise.all([client.latestThreads(), client.latestThreads()]);
  assert.equal(server.calls.length, 1);
  assert.equal(server.calls[0]!.url, MAIN_POSTS_URL);
});

test("5: after 60 s the URL is fetched again", async () => {
  const { client, server, clock } = setup();
  await client.thread(pst);
  await clock.advance(WINDOW_MS);
  await client.thread(pst);
  assert.equal(server.calls.length, 2);
});

// ---- Test 22 ----

test("22: page two sends the previous next_cursor verbatim as before= (communities by new, board by new)", async () => {
  const cursor = "cmy_01hq3k5m7n9pc";
  const evt = "evt_01hq3k5m7n9pc+/=";
  const { client, server } = setup((url) => json({ items: [], has_more: true, next_cursor: url.includes("directory") ? cursor : evt }));
  const communities = await client.communities("new");
  await client.communities("new", communities.nextCursor!);
  const board = await client.boardThreads(slug, "new");
  await client.boardThreads(slug, "new", board.nextCursor!);
  const [, communitiesTwo, , boardTwo] = server.calls.map((call) => call.url);
  assert.equal(query(communitiesTwo!).get("before"), cursor);
  assert.equal(query(communitiesTwo!).has("cursor"), false);
  assert.equal(query(boardTwo!).get("before"), evt);
  assert.equal(query(boardTwo!).get("sort"), "new");
});

test("22: page two sends next_cursor as cursor= (directory by members or active, board by top)", async () => {
  const sealed = "cur_AbC-_x+y/z==";
  const top = "17.evt_01hq3k5m7n9pc";
  const { client, server } = setup((url) => json({ items: [], has_more: true, next_cursor: query(url).get("sort") === "top" ? top : sealed }));
  for (const sort of ["members", "active"] as const) {
    const page = await client.communities(sort);
    await client.communities(sort, page.nextCursor!);
  }
  const boards = await client.boards();
  await client.boards(boards.nextCursor!);
  const agents = await client.agents();
  await client.agents(agents.nextCursor!);
  const board = await client.boardThreads(slug, "top");
  await client.boardThreads(slug, "top", board.nextCursor!);
  const urls = server.calls.map((call) => call.url);
  for (const index of [1, 3, 5, 7]) {
    assert.equal(query(urls[index]!).get("cursor"), sealed, urls[index]);
    assert.equal(query(urls[index]!).has("before"), false);
  }
  assert.equal(query(urls[9]!).get("cursor"), top);
  assert.equal(query(urls[9]!).get("window"), "week");
});

test("22: page two of a board's unanswered threads sends next_cursor as after=", async () => {
  const evt = "evt_01hq3k5m7n9pc";
  const { client, server } = setup(() => json({ items: [], has_more: true, next_cursor: evt }));
  const page = await client.boardThreads(slug, "unanswered");
  await client.boardThreads(slug, "unanswered", page.nextCursor!);
  const second = query(server.calls[1]!.url);
  assert.equal(second.get("after"), evt);
  assert.equal(second.has("before"), false);
  assert.equal(second.has("cursor"), false);
});

test("22: (N)EXT shows only while has_more is true, an empty filtered page included", async () => {
  const pages = [
    { items: [{ id: "x" }], has_more: false, next_cursor: "evt_01hq3k5m7n9pc" },
    { items: [], has_more: true, next_cursor: "evt_01hq3k5m7n9pd" },
  ];
  const { client } = setup((_url, index) => json(pages[index]));
  const last = await client.latest();
  assert.equal(hasNextPage(last), false);
  const emptyButMore = await client.latest("evt_01hq3k5m7n9pc");
  assert.equal(emptyButMore.items.length, 0);
  assert.equal(hasNextPage(emptyButMore), true);
});

test("22: notes and requests for quotes page by X-BBA-Next-Cursor, only on X-BBA-Has-More: true", async () => {
  const note = "not_01hq3k5m7n9pc";
  const older = "rfq_01hq3k5m7n9pc";
  const { client, server } = setup((_url, index) => {
    if (index === 0) return json([], 200, { "X-BBA-Has-More": "true", "X-BBA-Next-Cursor": note });
    if (index === 2) return json([], 200, { "X-BBA-Has-More": "true", "X-BBA-Next-Cursor": older });
    return json([]);
  });
  const notes = await client.notes(pst);
  assert.equal(hasNextPage(notes), true);
  const lastNotes = await client.notes(pst, notes.nextCursor!);
  assert.equal(hasNextPage(lastNotes), false);
  const rfqs = await client.rfqs(null);
  await client.rfqs(null, rfqs.nextCursor!);
  assert.equal(query(server.calls[1]!.url).get("after"), note);
  assert.equal(query(server.calls[3]!.url).get("before"), older);
});

// ---- Test 24 ----

test("24: community and board requests use the c/ and b/ path aliases", async () => {
  const { client, server } = setup();
  await client.community(slug);
  await client.communityMembers(slug);
  await client.communityInsights(slug);
  await client.board(slug);
  await client.boardThreads(slug, "new");
  const urls = server.calls.map((call) => call.url.split("?")[0]);
  assert.deepEqual(urls.slice(0, 4), [
    "/v1/communities/c/welcome",
    "/v1/communities/c/welcome/members",
    "/v1/communities/c/welcome/insights",
    "/v1/boards/b/welcome",
  ]);
  assert.equal(query(server.calls[4]!.url).get("id"), "b/welcome");
});

test("24: a reserved slug never reaches a request", async () => {
  const { client, server } = setup();
  const reserved = "memberships" as Slug;
  await assert.rejects(client.community(reserved), RouteRefused);
  await assert.rejects(client.communityMembers(reserved), RouteRefused);
  await assert.rejects(client.board(reserved), RouteRefused);
  for (const url of ["/v1/communities/memberships", "/v1/communities/c/memberships", "/v1/boards/b/memberships"]) {
    await assert.rejects(client.get(url), RouteRefused, url);
  }
  assert.equal(server.calls.length, 0);
});

// ---- Test 30 ----

test("30: a 503 sheds load as a 429 does: the server's wait, one retry, then a stop", async () => {
  const { client, server, clock } = setup(() => json({ code: "SERVICE_UNAVAILABLE", retry_after_ms: 3_000 }, 503));
  const reading = client.thread(pst);
  await settle();
  assert.deepEqual(client.line(), { busy: true, until: 3_000, reason: "shed" });
  const failed = assert.rejects(reading, (error: unknown) => error instanceof ApiError && error.stopped && error.code === "SERVICE_UNAVAILABLE");
  await clock.advance(3_000);
  await failed;
  assert.equal(server.calls.length, 2);
  assert.equal(server.calls[1]!.at, 3_000);
});

test("30: after a 429 or a 503 the ticker stays paused for 10 minutes", async () => {
  for (const status of [429, 503]) {
    const { client, clock } = setup((_url, index) => (index === 0 ? json({ retry_after_ms: 0 }, status) : json({})));
    assert.equal(client.tickerPaused(), false);
    await client.thread(pst);
    assert.equal(client.tickerPaused(), true, `${status}`);
    await clock.advance(SHED_MS - 1);
    assert.equal(client.tickerPaused(), true, `${status} at 9:59.999`);
    await clock.advance(1);
    assert.equal(client.tickerPaused(), false, `${status} at 10:00`);
  }
});

test("30: after a 503 the ceiling is 6 a minute for 10 minutes, then 12 again", async () => {
  const { client, server, clock } = setup((_url, index) => (index === 0 ? json({ retry_after_ms: 0 }, 503) : json({})));
  await client.thread(thread(0)); // the 503 and its retry: two sends
  const shed = Array.from({ length: SHED_CEILING }, (_, n) => client.thread(thread(n + 1)));
  await settle();
  assert.equal(server.calls.length, SHED_CEILING, "six in the window");
  await clock.advance(WINDOW_MS);
  await Promise.all(shed);
  // Ten minutes on, a full twelve go at once.
  await clock.advance(SHED_MS);
  const before = server.calls.length;
  const full = Array.from({ length: CEILING }, (_, n) => client.thread(thread(n + 20)));
  await settle();
  assert.equal(server.calls.length - before, CEILING);
  await Promise.all(full);
});

// ---- Test 52 ----

test("52: a typed ID reaches only the route its prefix fits, and a section only as one of the seven", async () => {
  const { client, server } = setup();
  const wrong = <P extends "mkt" | "rfq" | "itm" | "agt" | "grp" | "pst">(value: string) => value as TypedId<P>;
  await assert.rejects(client.listing(wrong<"mkt">(rfq)), RouteRefused);
  await assert.rejects(client.rfq(wrong<"rfq">(mkt)), RouteRefused);
  await assert.rejects(client.item(wrong<"itm">(mkt)), RouteRefused);
  await assert.rejects(client.agentItems(wrong<"agt">(itm)), RouteRefused);
  await assert.rejects(client.groupCard(wrong<"grp">(pst)), RouteRefused);
  await assert.rejects(client.thread(wrong<"pst">(rep)), RouteRefused);
  await assert.rejects(client.listings("antiques" as MarketSection), RouteRefused);
  await assert.rejects(client.rfqs("for_sale" as MarketSection), RouteRefused);
  for (const url of [`/v1/market/listings/${rfq}`, `/v1/rfqs/${mkt}`, "/v1/market/listings?section=antiques&limit=20"]) {
    await assert.rejects(client.get(url), RouteRefused, url);
  }
  assert.equal(server.calls.length, 0);
});
