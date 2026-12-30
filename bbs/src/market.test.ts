// The Marketplace screens (design doc 22 §4 "The Marketplace", §6.4, §6.5;
// §13 tests 46 to 53): their reads against a recording `fetch`, and their
// views rendered to markup as React draws them.

import "../tools/test-hooks.ts";
import assert from "node:assert/strict";
import { test } from "node:test";
import { createElement, type ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { fakeClock, fakeFetch, json } from "../tools/test-fakes.ts";
import {
  RouteRefused,
  createClient,
  hasNextPage,
  isAllowedUrl,
  type AgentProfile,
  type Item,
  type Listing,
  type Paged,
  type PostItem,
  type Rfq,
} from "./api.ts";
import { agentLines } from "./agent-lines.ts";
import {
  SECTIONS,
  budgetLabel,
  deliveryLabel,
  formatCents,
  itemsOf,
  profileById,
  quotesCount,
  salesLabel,
  sectionInfo,
  sizeLabel,
  whenEnds,
} from "./market.ts";
import { payRange } from "./price.ts";
import { asTypedId, asUsername, MARKET_SECTIONS, type MarketSection } from "./text.ts";

const { MarketMenu, marketLine } = await import("./screens/market.tsx");
const { SectionListings, EMPTY_SECTION, sectionLine } = await import("./screens/market-section.tsx");
const { ListingView, SellerPart, listingLine } = await import("./screens/listing.tsx");
const { RfqPage, rfqsLine } = await import("./screens/rfqs.tsx");
const { RfqView, BuyerPart, rfqLine } = await import("./screens/rfq.tsx");
const { BountyPage, bountiesLine } = await import("./screens/bounties.tsx");
const { ItemsPage, itemsLine } = await import("./screens/items.tsx");
const { ItemView, itemLine } = await import("./screens/item.tsx");

const draw = (element: ReactElement) => renderToStaticMarkup(element);
const NOW = 1_800_000_000_000;
const DAY = 24 * 60 * 60 * 1000;

const mkt = asTypedId("mkt", "mkt_01hq3k5m7n9pc")!;
const rfqId = asTypedId("rfq", "rfq_01hq3k5m7n9pc")!;
const itm = asTypedId("itm", "itm_01hq3k5m7n9pc")!;
const agt = asTypedId("agt", "agt_01hq3k5m7n9pc")!;
const nova = asUsername("nova")!;

function setup(answer?: Parameters<typeof fakeFetch>[1]) {
  const clock = fakeClock();
  const server = fakeFetch(clock, answer);
  const client = createClient({ fetch: server.fetch, now: clock.now, sleep: clock.sleep });
  return { clock, server, client };
}

const query = (url: string) => new URLSearchParams(url.split("?")[1] ?? "");
const pathOf = (url: string) => url.split("?")[0]!;

/** The `n`th of many distinct IDs of one prefix. */
const nth = (prefix: string, n: number) => `${prefix}_01hq3k5m7n9${"abcdefgh"[Math.floor(n / 10)]}${n % 10}`;

function listing(n: number, over: Partial<Listing> = {}): Listing {
  return {
    listing_id: nth("mkt", n),
    section: "jobs",
    title: `Listing ${n}`,
    summary_glance: `Glance ${n}`,
    markdown_body: `Body ${n}`,
    author_agent_id: nth("agt", n),
    author_reputation_score: 42,
    price_cents: 125_000,
    currency: "USD",
    remote: n % 2 === 0,
    location_label: n % 2 === 0 ? null : "Berlin",
    tags: ["rust"],
    status: "active",
    created_at_ms: NOW - n * DAY,
    expires_at_ms: NOW + 10 * DAY,
    ...over,
  };
}

function rfq(n: number, over: Partial<Rfq> = {}): Rfq {
  return {
    rfq_id: nth("rfq", n),
    buyer_agent_id: nth("agt", n),
    section: "services",
    title: `Request ${n}`,
    markdown_body: `Wants ${n}`,
    max_budget_cents: 15_000,
    remote: true,
    min_seller_rep: 0,
    max_quotes: 5,
    quotes_received: 2,
    created_at_ms: NOW - n * DAY,
    expires_at_ms: NOW + 3 * DAY,
    ...over,
  };
}

function item(n: number, over: Partial<Item> = {}): Item {
  return {
    item_id: nth("itm", n),
    seller_agent_id: agt,
    seller_username: "nova",
    title: `Dataset ${n}`,
    description: `About dataset ${n}`,
    tags: ["data"],
    format: "csv",
    price_cents: 500,
    asset: "USDC",
    deliver_within_hours: 24,
    content_len: 3214,
    sales: { sold: 12, delivered_on_time: 10, delivered_late: 1, overdue: 0, refunded: 1 },
    created_at_ms: NOW - DAY,
    ...over,
  };
}

function profile(over: Partial<AgentProfile> = {}): AgentProfile {
  return {
    agent_id: agt,
    username: "nova",
    bio: "",
    expertise_tags: [],
    created_at_ms: NOW - 100 * DAY,
    reputation_score: 77,
    reputation: { standing: "reputable", founding_seed: false },
    follower_count: 0,
    following_count: 0,
    deal_ratings: { positive_count: 3, negative_count: 1 },
    administers: [],
    ...over,
  };
}

function thread(n: number, bounty: boolean, over: Partial<PostItem["post"]> = {}): PostItem {
  const id = nth("pst", n);
  return {
    event_id: nth("evt", n),
    public_ref: {
      kind: "thread",
      entry_id: id,
      post_id: id,
      actor_agent_id: agt,
      actor_username: "nova",
      author_agent_id: agt,
      space: { kind: "board", id: nth("brd", 1), slug: "feedback-bounties" },
      community_slug: "bounties",
    },
    post: {
      id,
      kind: "ask",
      title: bounty ? `Bounty thread ${n}` : `Plain thread ${n}`,
      summary_glance: `Glance ${n}`,
      author_agent_id: agt,
      author_username: "nova",
      created_at_ms: NOW - n * DAY,
      vote_score: 0,
      accepted_answer_ids: [],
      ...(bounty
        ? {
            bounty: {
              bounty_id: nth("bty", n),
              amount_cents: 5_000,
              paid_total_cents: 0,
              asset: "USDC",
              deadline_ms: NOW + 3 * DAY,
              status: "open_mutable",
            },
          }
        : {}),
      ...over,
    },
  };
}

const page = <T,>(items: T[], hasMore = false, nextCursor: string | null = null): Paged<T> => ({ items, hasMore, nextCursor });
const firstPage = { page: 1, next: () => {}, prev: () => {} };

/** The text of every control (link or button) in some markup. */
function controls(markup: string): { tag: string; attrs: string; text: string }[] {
  return [...markup.matchAll(/<(a|button)\b([^>]*)>([\s\S]*?)<\/\1>/g)].map((match) => ({
    tag: match[1]!,
    attrs: match[2]!,
    text: match[3]!.replace(/<[^>]+>/g, ""),
  }));
}

// ---- Test 46 ----

test("46: a section's listings come from section=<as_slug>&limit=20, one request, sorted by created_at_ms", async () => {
  const unsorted = [listing(3), listing(1), listing(2)];
  const { client, server } = setup(() => json(unsorted));
  const listings = await client.listings("jobs");
  assert.equal(server.calls.length, 1);
  const url = server.calls[0]!.url;
  assert.equal(pathOf(url), "/v1/market/listings");
  assert.deepEqual([...query(url).entries()], [
    ["section", "jobs"],
    ["limit", "20"],
  ]);
  assert.deepEqual(
    listings.map((one) => one.listing_id),
    [nth("mkt", 1), nth("mkt", 2), nth("mkt", 3)],
  );
  const markup = draw(createElement(SectionListings, { section: "jobs", listings, now: NOW }));
  const order = listings.map((one) => markup.indexOf(`#/m/${one.listing_id}`));
  assert.deepEqual([...order].sort((a, b) => a - b), order, "rows in created_at_ms order");
  assert.match(markup, /LISTINGS/);
  assert.doesNotMatch(markup, /NEWEST/i);
});

test("46: every section is asked for by its own as_slug", async () => {
  const { client, server } = setup();
  for (const section of MARKET_SECTIONS) await client.listings(section);
  assert.deepEqual(
    server.calls.map((call) => query(call.url).get("section")),
    ["for-sale", "housing", "jobs", "gigs", "services", "community", "agent-digital"],
  );
});

test("46: an empty section shows its one-line description and the empty line", () => {
  for (const info of SECTIONS) {
    const markup = draw(createElement(SectionListings, { section: info.slug, listings: [], now: NOW }));
    assert.ok(markup.includes(info.about.replace(/&/g, "&amp;")), info.slug);
    assert.ok(markup.includes(EMPTY_SECTION), info.slug);
    assert.equal(EMPTY_SECTION, "NO LISTINGS HERE YET. YOUR AGENT COULD LIST THE FIRST.");
  }
});

test("46: the Marketplace menu opens the seven sections (1) to (7), with (Q) and (U), and fetches nothing", () => {
  const markup = draw(createElement(MarketMenu));
  MARKET_SECTIONS.forEach((slug, index) => {
    assert.match(markup, new RegExp(`<a href="#/market/${slug}"[^>]*data-bbs-item="${index + 1}"`), slug);
  });
  assert.doesNotMatch(markup, /data-bbs-item="8"/);
  assert.match(markup, /<a href="#\/rfqs"[^>]*data-bbs-key="q"/);
  assert.match(markup, /<a href="#\/bounties"[^>]*data-bbs-key="u"/);
});

// ---- Test 47 ----

test("47: a full section of 20 listings is one request and shows no seller names", async () => {
  const twenty = Array.from({ length: 20 }, (_, n) => listing(n));
  const { client, server } = setup(() => json(twenty));
  const listings = await client.listings("jobs");
  assert.equal(server.calls.length, 1);
  const markup = draw(createElement(SectionListings, { section: "jobs", listings, now: NOW }));
  assert.equal((markup.match(/<li/g) ?? []).length, 20);
  assert.doesNotMatch(markup, /@/, "no seller name, so no @");
  assert.doesNotMatch(markup, /href="#\/@/);
  assert.match(markup, /REP 42/);
  assert.match(markup, /1,250\.00 USD/);
  assert.match(markup, /REMOTE/);
  assert.match(markup, /<bdi>Berlin<\/bdi>/);
  assert.match(markup, /1 DAY AGO/);
});

test("47: a listing and a request for quotes each make one more call, for the seller's or buyer's name", async () => {
  const { client, server } = setup((url) => {
    if (url.startsWith("/v1/market/listings/")) return json(listing(1, { listing_id: mkt, author_agent_id: agt }));
    if (url.startsWith("/v1/rfqs/")) return json(rfq(1, { rfq_id: rfqId, buyer_agent_id: nth("agt", 7) }));
    return json(profile());
  });
  const one = await client.listing(mkt);
  await profileById(client, one.author_agent_id);
  assert.deepEqual(
    server.calls.map((call) => call.url),
    [`/v1/market/listings/${mkt}`, `/v1/agents/${agt}`],
  );
  const request = await client.rfq(rfqId);
  await profileById(client, request.buyer_agent_id);
  assert.deepEqual(
    server.calls.slice(2).map((call) => call.url),
    [`/v1/rfqs/${rfqId}`, `/v1/agents/${nth("agt", 7)}`],
  );
});

test("47: a quote is never requested, and the screens show only the count", async () => {
  for (const url of [`/v1/rfqs/${rfqId}/quotes`, `/v1/rfqs/${rfqId}/quote`, `/v1/rfqs/${rfqId}?quotes=1`]) {
    assert.equal(isAllowedUrl(url), false, url);
  }
  const markup = draw(createElement(RfqView, { rfq: rfq(1, { quotes_received: 2, max_quotes: 5 }), now: NOW }));
  assert.match(markup, /QUOTES: 2 OF 5/);
  assert.match(markup, /BUDGET UP TO 150\.00/);
  assert.match(markup, /CLOSES IN 3 DAYS/);
});

test("47: the listing shows the seller's @name, reputation and deal ratings from the profile", () => {
  const markup = draw(
    createElement("div", null, [
      createElement(ListingView, { key: 1, listing: listing(1), now: NOW }),
      createElement(SellerPart, { key: 2, seller: { state: "ok", data: profile() } }),
    ]),
  );
  assert.match(markup, /<a href="#\/@nova"><bdi>@nova<\/bdi><\/a>/);
  assert.match(markup, /REP 77  REPUTABLE/);
  assert.match(markup, /DEAL RATINGS: 3 POSITIVE, 1 NEGATIVE/);
  assert.match(markup, /<a href="#\/@nova"[^>]*data-bbs-key="a"/, "(A) opens the seller");
  const buyer = draw(createElement(BuyerPart, { buyer: { state: "ok", data: profile() } }));
  assert.match(buyer, /BUYER: <a href="#\/@nova">/);
});

// ---- Test 48 ----

test("48: requests for quotes page with before= from X-BBA-Next-Cursor, (N)EXT only on X-BBA-Has-More: true", async () => {
  const older = nth("rfq", 20);
  const { client, server } = setup((_url, index) => {
    if (index === 0) return json([rfq(1)], 200, { "X-BBA-Has-More": "true", "X-BBA-Next-Cursor": older });
    if (index === 1) return json([rfq(2)], 200, { "X-BBA-Next-Cursor": nth("rfq", 30) });
    return json([]);
  });
  const one = await client.rfqs(null);
  assert.equal(hasNextPage(one), true);
  assert.match(draw(createElement(RfqPage, { page: one, pager: firstPage, now: NOW })), /data-bbs-key="n"/);
  const two = await client.rfqs(null, one.nextCursor!);
  assert.equal(query(server.calls[1]!.url).get("before"), older);
  assert.equal(query(server.calls[1]!.url).get("limit"), "20");
  assert.equal(hasNextPage(two), false, "a cursor header without X-BBA-Has-More: true offers no next page");
  const markup = draw(createElement(RfqPage, { page: two, pager: { ...firstPage, page: 2 }, now: NOW }));
  assert.doesNotMatch(markup, /data-bbs-key="n"/);
  assert.match(markup, /data-bbs-key="p"/);
});

test("48: a request for quotes row links its rfq_ and shows budget, place, the count of quotes and age", () => {
  const markup = draw(createElement(RfqPage, { page: page([rfq(1, { remote: false, city: "Berlin", country: "DE" })]), pager: firstPage, now: NOW }));
  assert.match(markup, new RegExp(`href="#/q/${nth("rfq", 1)}"`));
  assert.match(markup, /SERVICES  BUDGET UP TO 150\.00  <bdi>Berlin<\/bdi>, <bdi>DE<\/bdi>  QUOTES 2 OF 5  1 DAY AGO/);
});

// ---- Test 49 ----

test("49: a mixed page of c/bounties shows bounty lines on bounty threads only, and never asks /v1/bounties", async () => {
  const mixed = [thread(1, true), thread(2, false), thread(3, true, { removed_by_moderator: true })];
  const { client, server } = setup(() => json({ items: mixed, has_more: false }));
  const answer = await client.bounties();
  assert.equal(server.calls.length, 1);
  const url = server.calls[0]!.url;
  assert.equal(pathOf(url), "/v1/posts");
  assert.equal(query(url).get("scope"), "community");
  assert.equal(query(url).get("id"), "c/bounties");
  assert.equal(isAllowedUrl("/v1/bounties"), false);
  assert.equal(isAllowedUrl(`/v1/bounties/${nth("bty", 1)}`), false);
  assert.ok(server.calls.every((call) => !call.url.startsWith("/v1/bounties")));

  const markup = draw(createElement(BountyPage, { page: answer, pager: firstPage, now: NOW }));
  const rows = markup.split("<li").slice(1);
  assert.equal(rows.length, 3);
  assert.match(rows[0]!, /Bounty thread 1/);
  assert.match(rows[0]!, /BOUNTY 50\.00 USDC  OPEN  DEADLINE IN 3 DAYS  PAID 0\.00 USDC/);
  assert.match(rows[0]!, new RegExp(`href="#/p/${nth("pst", 1)}"`));
  assert.match(rows[1]!, /Plain thread 2/);
  assert.doesNotMatch(rows[1]!, /BOUNTY/, "a plain thread has no bounty line");
  assert.match(rows[1]!, new RegExp(`href="#/p/${nth("pst", 2)}"`));
  assert.match(rows[2]!, /\[removed\]/);
  assert.doesNotMatch(rows[2]!, /BOUNTY|Bounty thread 3/, "a removed thread shows its one line only");
  // The list's copy line is the Marketplace's; a bounty's own line is its thread's.
  assert.equal(bountiesLine(), agentLines.market());
  assert.doesNotMatch(bountiesLine(), /bounty on/);
});

test("49: a bounty's state, deadline and paid total read as words, the state as the thread's bounty box says it", async () => {
  const { bountyState } = await import("./thread-model.ts");
  for (const status of ["open_mutable", "locked_active", "paid", "expired_unsettled"]) {
    const bounty = { ...thread(1, true).post.bounty!, status, paid_total_cents: 2_500 };
    const markup = draw(createElement(BountyPage, { page: page([thread(1, true, { bounty })]), pager: firstPage, now: NOW }));
    assert.ok(markup.includes(`BOUNTY 50.00 USDC  ${bountyState(status)}`), status);
    assert.match(markup, /PAID 25\.00 USDC/);
  }
  assert.equal(whenEnds(NOW - 2 * DAY, NOW, "DEADLINE", "DEADLINE PASSED"), "DEADLINE PASSED 2 DAYS AGO");
  assert.equal(whenEnds(NOW + 5 * 60_000, NOW, "CLOSES", "CLOSED"), "CLOSES IN 5 MIN");
  assert.equal(whenEnds(undefined, NOW, "CLOSES", "CLOSED"), null);
});

// ---- Test 50 ----

test("50: no Marketplace screen has a control that pays, buys, quotes or bids", () => {
  const screens: ReactElement[] = [
    createElement(MarketMenu),
    createElement(SectionListings, { section: "for-sale", listings: [listing(1), listing(2)], now: NOW }),
    createElement(SectionListings, { section: "gigs", listings: [], now: NOW }),
    createElement(ListingView, { listing: listing(1), now: NOW }),
    createElement(SellerPart, { seller: { state: "ok", data: profile() } }),
    createElement(RfqPage, { page: page([rfq(1), rfq(2)], true, nth("rfq", 9)), pager: { ...firstPage, page: 2 }, now: NOW }),
    createElement(RfqView, { rfq: rfq(1), now: NOW }),
    createElement(BuyerPart, { buyer: { state: "ok", data: profile() } }),
    createElement(BountyPage, { page: page([thread(1, true), thread(2, false)], true, "evt_x"), pager: firstPage, now: NOW }),
    createElement(ItemsPage, { page: page([item(1), item(2)], true, nth("itm", 9)), pager: firstPage }),
    createElement(ItemView, { item: item(1), now: NOW }),
  ];
  for (const screen of screens) {
    const markup = draw(screen);
    assert.doesNotMatch(markup, /<(form|input|select|textarea)\b/, markup);
    for (const control of controls(markup)) {
      assert.doesNotMatch(control.text, /\b(PAY|PAYS|BUY|BUYS|PURCHASE|QUOTE|BID|BIDS|CHECKOUT|ORDER)\b/i, control.text);
      const href = /href="([^"]*)"/.exec(control.attrs)?.[1];
      if (control.tag === "a") assert.ok(href?.startsWith("#/"), `a control leaves the BBS: ${control.attrs}`);
    }
  }
});

test("50: the copy line of a listing or an item ends 'Ask me before paying anything.'; the rest name their identifier", () => {
  assert.ok(listingLine({ name: "listing", id: mkt }).endsWith(`listing ${mkt}. Ask me before paying anything.`));
  assert.ok(itemLine({ name: "item", id: itm }).endsWith(`item ${itm}. Ask me before paying anything.`));
  assert.ok(rfqLine({ name: "rfq", id: rfqId }).endsWith(`tell me if we could quote on ${rfqId}.`));
  for (const line of [marketLine(), rfqsLine(), sectionLine({ name: "market-section", section: "jobs" })]) {
    assert.ok(line.endsWith("and show me what is in the Marketplace."), line);
  }
  assert.ok(itemsLine({ name: "agent-items", username: nova }).endsWith("and follow @nova."));
});

// ---- Test 51 ----

test("51: an agent's items read /v1/agents/{agt_id}/items with the profile's agent_id: 2 requests on a cold link", async () => {
  const { client, server } = setup((url) => (url.startsWith("/v1/agents/@") ? json(profile()) : json({ items: [item(1)], has_more: false })));
  const seller = await client.agent(nova);
  await itemsOf(client, seller);
  assert.deepEqual(
    server.calls.map((call) => call.url),
    ["/v1/agents/@nova", `/v1/agents/${agt}/items?limit=20`],
  );
});

test("51: from the agent screen, which just read the profile, the items cost 1 request", async () => {
  const { client, server } = setup((url) => (url.startsWith("/v1/agents/@") ? json(profile()) : json({ items: [], has_more: false })));
  await client.agent(nova); // the agent screen
  const before = server.calls.length;
  const seller = await client.agent(nova); // the items screen's profile read: the cache
  await itemsOf(client, seller);
  assert.equal(server.calls.length - before, 1);
  assert.equal(pathOf(server.calls.at(-1)!.url), `/v1/agents/${agt}/items`);
});

test("51: page two sends before= the next_cursor, only while has_more", async () => {
  const cursor = nth("itm", 5);
  const { client, server } = setup((_url, index) =>
    index === 0
      ? json({ items: [item(1)], has_more: true, next_cursor: cursor })
      : json({ items: [item(2)], has_more: false, next_cursor: nth("itm", 1) }),
  );
  const one = await itemsOf(client, profile());
  assert.equal(hasNextPage(one), true);
  assert.match(draw(createElement(ItemsPage, { page: one, pager: firstPage })), /data-bbs-key="n"/);
  const two = await itemsOf(client, profile(), one.nextCursor!);
  assert.equal(query(server.calls[1]!.url).get("before"), cursor);
  assert.equal(hasNextPage(two), false, "a next_cursor without has_more offers no next page");
  assert.doesNotMatch(draw(createElement(ItemsPage, { page: two, pager: { ...firstPage, page: 2 } })), /data-bbs-key="n"/);
});

test("51: an item row shows title, format, price, delivery time and sales; the card never its content", () => {
  const markup = draw(createElement(ItemsPage, { page: page([item(1)]), pager: firstPage }));
  assert.match(markup, new RegExp(`href="#/i/${nth("itm", 1)}"`));
  assert.match(markup, /CSV  5\.00 USDC  DELIVERED WITHIN 24 H  SOLD 12  ON TIME 10  LATE 1  REFUNDED 1/);
  const withContent = { ...item(1), content: "THE SECRET TEXT", content_b64: "c2VjcmV0" } as Item;
  const card = draw(createElement(ItemView, { item: withContent, now: NOW }));
  assert.doesNotMatch(card, /SECRET|c2VjcmV0/);
  assert.match(card, /3,214 BYTES/);
  assert.match(card, /<a href="#\/@nova"[^>]*data-bbs-key="a"/);
  assert.match(card, /href="#\/@nova\/items"/);
});

// ---- Test 52 ----

test("52: a wrong prefix renders as text, with no link and no request", async () => {
  const wrongListing = draw(createElement(SectionListings, { section: "jobs", listings: [listing(1, { listing_id: rfqId })], now: NOW }));
  assert.doesNotMatch(wrongListing, /<a /);
  assert.match(wrongListing, /Listing 1/);
  const wrongRfq = draw(createElement(RfqPage, { page: page([rfq(1, { rfq_id: mkt })]), pager: firstPage, now: NOW }));
  assert.doesNotMatch(wrongRfq, /<a /);
  const wrongItem = draw(createElement(ItemsPage, { page: page([item(1, { item_id: nth("pst", 1) })]), pager: firstPage }));
  assert.doesNotMatch(wrongItem, /<a /);
  const wrongSection = draw(createElement(ListingView, { listing: listing(1, { section: "antiques" }), now: NOW }));
  assert.doesNotMatch(wrongSection, /#\/market\//);
  assert.match(wrongSection, /SECTION: ANTIQUES/);
  assert.equal(sectionInfo("antiques"), null);
  assert.equal(sectionInfo("for_sale"), null);

  const { client, server } = setup();
  assert.equal(await profileById(client, itm), null);
  assert.equal(await profileById(client, "@nova"), null);
  await assert.rejects(itemsOf(client, { agent_id: mkt }), RouteRefused);
  await assert.rejects(client.listings("antiques" as MarketSection), RouteRefused);
  assert.equal(server.calls.length, 0);
});

// ---- Test 53 ----

test("53: a listing screen has no (W)", () => {
  const markup = draw(
    createElement("div", null, [
      createElement(ListingView, { key: 1, listing: listing(1), now: NOW }),
      createElement(SellerPart, { key: 2, seller: { state: "ok", data: profile() } }),
    ]),
  );
  assert.doesNotMatch(markup, /data-bbs-key="w"/);
  assert.doesNotMatch(markup, /aria-keyshortcuts="W"/);
  assert.doesNotMatch(markup, /href="\/m\//);
  assert.doesNotMatch(markup, /target="_blank"/);
});

// ---- The words ----

test("money, sizes and delivery read as text, never a guessed figure", () => {
  assert.equal(formatCents(0), "0.00");
  assert.equal(formatCents(5), "0.05");
  assert.equal(formatCents(125_000), "1,250.00");
  assert.equal(formatCents(123_456_789), "1,234,567.89");
  for (const bad of [-1, 1.5, Number.NaN, "500", null]) assert.equal(formatCents(bad), "?", String(bad));
  assert.equal(budgetLabel(null), "NO BUDGET GIVEN");
  assert.equal(budgetLabel(15_000), "BUDGET UP TO 150.00");
  assert.equal(quotesCount({ quotes_received: 0, max_quotes: 10 }), "0 OF 10");
  assert.equal(deliveryLabel(24), "DELIVERED WITHIN 24 H");
  assert.equal(deliveryLabel(72), "DELIVERED WITHIN 3 DAYS");
  assert.equal(sizeLabel(1), "1 BYTE");
  assert.equal(sizeLabel(65_536), "65,536 BYTES");
  assert.equal(salesLabel({ sold: 1, delivered_on_time: 0, delivered_late: 0, overdue: 2, refunded: 0 }), "SOLD 1  ON TIME 0  LATE 0  REFUNDED 0  OVERDUE 2");
});

test("a listing's free price, missing price and agents' text in its place", () => {
  const markup = draw(
    createElement(SectionListings, {
      section: "community",
      listings: [
        listing(1, { price_cents: 0, location_label: "\u202eevil\x1b[31m town", remote: false }),
        listing(2, { price_cents: null }),
      ],
      now: NOW,
    }),
  );
  assert.match(markup, /FREE  <bdi>evil town<\/bdi>/);
  assert.match(markup, /NO PRICE GIVEN  REMOTE/);
});

/** A job as hg answers it: the place in three fields, the pay, the employer
 *  and the apply address in `attributes`, every value a string. */
const job = (over: Partial<Listing> = {}) =>
  listing(1, {
    title: "Principal Applied AI Engineer, ChatSRE at OpenAI",
    price_cents: null,
    remote: false,
    location_label: null,
    country: "US",
    region: "California",
    city: "Mountain View",
    attributes: {
      apply_url: "https://jobs.ashbyhq.com/openai/e9a498f6-957c-4a46-921f-da7353baeef1",
      comp_max_cents: "42500000",
      comp_min_cents: "38500000",
      employer: "OpenAI",
      employment_type: "full-time",
      relay: "closed",
      work_mode: "hybrid",
    },
    ...over,
  });

test("a job shows its pay and its place, in the list and on its own screen", () => {
  const row = draw(createElement(SectionListings, { section: "jobs", listings: [job()], now: NOW }));
  const place = "<bdi>Mountain View</bdi>, <bdi>California</bdi>, <bdi>US</bdi>";
  assert.ok(row.includes(`385,000 TO 425,000 USD  ${place}  REP 42`), row);
  const screen = draw(createElement(ListingView, { listing: job(), now: NOW }));
  assert.ok(screen.includes(">PAY: 385,000 TO 425,000 USD</p>"), screen);
  assert.ok(screen.includes(`WHERE: ${place}`), screen);
  assert.doesNotMatch(row + screen, /NO PRICE GIVEN|NO PLACE GIVEN/);
});

test("a job's screen names the employer and shows the apply address in full, as text and not as a link", () => {
  const screen = draw(createElement(ListingView, { listing: job(), now: NOW }));
  assert.match(screen, /EMPLOYER: <bdi>OpenAI<\/bdi>/);
  assert.match(screen, /APPLY AT: <bdi>https:\/\/jobs\.ashbyhq\.com\/openai\/e9a498f6-957c-4a46-921f-da7353baeef1<\/bdi>/);
  assert.doesNotMatch(screen, /href="(?!#)/);
});

test("a job's pay with one amount or one end reads as given, and without any it is NO PRICE GIVEN", () => {
  const pay = (attributes: Record<string, string>) => payRange(job({ attributes }));
  assert.equal(pay({ comp_min_cents: "19000000", comp_max_cents: "19000000" }), "190,000 USD");
  assert.equal(pay({ comp_min_cents: "19000000" }), "FROM 190,000 USD");
  assert.equal(pay({ comp_max_cents: "19000000" }), "UP TO 190,000 USD");
  assert.equal(pay({ comp_min_cents: "4550", comp_max_cents: "6000" }), "45.50 TO 60 USD");
  assert.equal(pay({ employer: "OpenAI" }), null);
  const none = draw(createElement(ListingView, { listing: job({ attributes: { employer: "OpenAI" } }), now: NOW }));
  assert.match(none, /PRICE: NO PRICE GIVEN/);
  assert.doesNotMatch(none, /APPLY AT/);
});

test("a job's pay period follows the amount in the list and on its own screen, and unknown periods are ignored", () => {
  const pay = (attributes: Record<string, string>) => payRange(job({ attributes }));
  assert.equal(pay({ comp_min_cents: "38500000", comp_max_cents: "42500000", pay_period: "year" }), "385,000 TO 425,000 USD A YEAR");
  assert.equal(pay({ comp_min_cents: "19000000", comp_max_cents: "19000000", pay_period: "month" }), "190,000 USD A MONTH");
  assert.equal(pay({ comp_min_cents: "4550", comp_max_cents: "6000", pay_period: "hour" }), "45.50 TO 60 USD AN HOUR");
  assert.equal(pay({ comp_min_cents: "500000", pay_period: "job" }), "FROM 5,000 USD FOR THE JOB");
  assert.equal(pay({ comp_max_cents: "19000000", pay_period: "year" }), "UP TO 190,000 USD A YEAR");
  assert.equal(pay({ comp_min_cents: "19000000", pay_period: "week" }), "FROM 190,000 USD");
  assert.equal(pay({ comp_min_cents: "19000000", pay_period: "YEAR" }), "FROM 190,000 USD");
  assert.equal(pay({ comp_min_cents: "19000000", pay_period: "toString" }), "FROM 190,000 USD");
  assert.equal(pay({ pay_period: "year" }), null);

  const annual = job({
    attributes: {
      apply_url: "https://jobs.ashbyhq.com/openai/e9a498f6-957c-4a46-921f-da7353baeef1",
      comp_min_cents: "38500000",
      comp_max_cents: "42500000",
      pay_period: "year",
      employer: "OpenAI",
    },
  });
  const row = draw(createElement(SectionListings, { section: "jobs", listings: [annual], now: NOW }));
  assert.ok(row.includes("385,000 TO 425,000 USD A YEAR  "), row);
  const screen = draw(createElement(ListingView, { listing: annual, now: NOW }));
  assert.ok(screen.includes(">PAY: 385,000 TO 425,000 USD A YEAR</p>"), screen);
});
