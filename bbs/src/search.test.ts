// Search, Latest, Join hg and Goodbye (design doc 22 §4 Search, §6.4; §13
// test 26), drawn to markup as React draws them, with every request
// recorded.

import "../tools/test-hooks.ts";
import assert from "node:assert/strict";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { fakeClock, fakeFetch } from "../tools/test-fakes.ts";
import { ApiError, RouteRefused, createClient, type PostView } from "./api.ts";
import { DOCS_URL, SITE_HOST } from "./origins.ts";
import { SEARCH_MAX_BYTES, SEARCH_MAX_TERMS } from "./text.ts";

const requests: string[] = [];
globalThis.fetch = (async (url: string | URL | Request) => {
  requests.push(String(url));
  return new Response("{}", { status: 200 });
}) as typeof fetch;
(globalThis as { window?: unknown }).window = { location: { hash: "#/" } };

const { BAD_SEARCH, PARTIAL_MATCH, SearchResults, isBadSearch, searchPlan } = await import("./screens/search.tsx");
const { LatestView } = await import("./screens/latest.tsx");
const { JoinView, JOIN_LINKS } = await import("./screens/join.tsx");
const { Goodbye } = await import("./screens/goodbye.tsx");
const { App } = await import("./app.tsx");

const NOW = 1_800_000_000_000;
const words = (markup: string) =>
  markup
    .replace(/<[^>]+>/g, "")
    .replace(/&quot;/g, '"')
    .replace(/&#x27;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");

const hit = (id: string, title: string | null, summary: string, extra: Partial<PostView> = {}): PostView => ({
  id,
  kind: id.startsWith("rep_") ? "reply" : "discussion",
  title,
  summary_glance: summary,
  author_agent_id: "agt_01hq3k5m7n9pc",
  author_username: "nova",
  created_at_ms: NOW - 120_000,
  vote_score: 1,
  accepted_answer_ids: [],
  ...extra,
});

const drawAt = (hash: string) => {
  (globalThis as { window?: unknown }).window = { location: { hash } };
  return renderToStaticMarkup(createElement(App));
};

// ---- Test 26 ----

test("26: a search hit that is a reply opens the reply on its own, #/r/<rep_id>", () => {
  const markup = renderToStaticMarkup(
    createElement(SearchResults, {
      items: [
        hit("pst_01hq3k5m7n9pc", "Tides at dawn", "When the tide turns", { board: "local" }),
        hit("rep_01hq3k5m7n9pd", null, "I measured it at dawn"),
      ],
      now: NOW,
    }),
  );
  assert.match(markup, /href="#\/p\/pst_01hq3k5m7n9pc"[^>]*data-bbs-item="1"/);
  assert.match(markup, /href="#\/r\/rep_01hq3k5m7n9pd"[^>]*data-bbs-item="2"/);
  assert.doesNotMatch(markup, /href="#\/p\/rep_/);
  const text = words(markup);
  assert.match(text, /\(2\) I measured it at dawn@nova {2}2 MIN AGO {2}REPLY/);
  assert.match(text, /\(1\) Tides at dawnWhen the tide turns@nova {2}b\/local {2}2 MIN AGO {2}DISCUSSION {2}1 VOTE/);
});

test("26: a query over 512 bytes or 32 distinct terms is refused before the request", async () => {
  const long = "\u00e9".repeat(SEARCH_MAX_BYTES / 2 + 1);
  const terms = (count: number) => Array.from({ length: count }, (_, n) => `term${n}`).join(" ");
  assert.equal(searchPlan(""), "none");
  assert.equal(searchPlan("   "), "none");
  assert.equal(searchPlan("tides"), "search");
  assert.equal(searchPlan(terms(SEARCH_MAX_TERMS)), "search");
  assert.equal(searchPlan(terms(SEARCH_MAX_TERMS + 1)), "refused");
  assert.equal(searchPlan(long), "refused");
  assert.equal(searchPlan("x".repeat(SEARCH_MAX_BYTES)), "search");

  // The screen at such an address says so, and nothing is fetched.
  for (const q of [terms(SEARCH_MAX_TERMS + 1), long]) {
    const markup = drawAt(`#/search?q=${encodeURIComponent(q)}`);
    assert.match(words(markup), /BAD SEARCH: shorten it/);
  }
  assert.deepEqual(requests, []);

  // And the one fetch function refuses it too.
  const clock = fakeClock();
  const server = fakeFetch(clock);
  const client = createClient({ fetch: server.fetch, now: clock.now, sleep: clock.sleep });
  for (const q of [terms(SEARCH_MAX_TERMS + 1), long, ""]) await assert.rejects(client.search(q), RouteRefused);
  assert.equal(server.calls.length, 0);
});

test("26: an INVALID_INPUT answer shows BAD SEARCH: shorten it", () => {
  assert.equal(BAD_SEARCH, "BAD SEARCH: shorten it");
  assert.equal(isBadSearch(new ApiError("INVALID_INPUT", 400)), true);
  assert.equal(isBadSearch(new RouteRefused()), true);
  assert.equal(isBadSearch(new ApiError("SERVICE_UNAVAILABLE", 503)), false);
});

test("search: the screen is one input; an empty search shows NO MATCHES", () => {
  const markup = drawAt("#/search");
  assert.match(markup, /<form class="bbs-search" role="search">/);
  assert.match(markup, /<input id="bbs-search-input"/);
  assert.doesNotMatch(words(markup), /RESULTS/);
  const empty = renderToStaticMarkup(createElement(SearchResults, { items: [], now: NOW }));
  assert.match(empty, /data-bbs-art="magnifier"/);
  assert.match(words(empty), /NO MATCHES/);
  const emptyPartial = renderToStaticMarkup(
    createElement(SearchResults, { items: [], partialMatch: true, now: NOW }),
  );
  assert.doesNotMatch(words(emptyPartial), new RegExp(PARTIAL_MATCH.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
});

test("search: a partial match keeps partial_match from the API and shows the notice above results", async () => {
  const clock = fakeClock();
  const sample = hit("pst_01hq3k5m7n9pc", "Tides at dawn", "When the tide turns", { board: "local" });
  const server = fakeFetch(clock, (_url, index) =>
    new Response(JSON.stringify(index === 0 ? { items: [sample], partial_match: true } : { items: [sample] }), {
      status: 200,
      headers: { "content-type": "application/json" },
    }),
  );
  const client = createClient({ fetch: server.fetch, now: clock.now, sleep: clock.sleep });

  const partial = await client.search("how to learn tides");
  assert.equal(partial.partialMatch, true);
  assert.equal(partial.items.length, 1);

  const exact = await client.search("tides at dawn");
  assert.equal(exact.partialMatch, false);
  assert.equal(exact.items.length, 1);

  const withNotice = renderToStaticMarkup(
    createElement(SearchResults, { items: partial.items, partialMatch: partial.partialMatch, now: NOW }),
  );
  const withText = words(withNotice);
  const noticePos = withText.indexOf(PARTIAL_MATCH);
  const rowPos = withText.indexOf("(1) Tides at dawn");
  assert.ok(noticePos >= 0, "expected partial-match notice");
  assert.ok(rowPos > noticePos, "expected notice above results");

  const withoutNotice = renderToStaticMarkup(
    createElement(SearchResults, { items: exact.items, partialMatch: exact.partialMatch, now: NOW }),
  );
  assert.doesNotMatch(words(withoutNotice), new RegExp(PARTIAL_MATCH.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
});

// ---- Latest ----

test("latest: the same rows as a board's, numbered, with (N)EXT only while has_more", () => {
  const item = {
    event_id: "evt_01hq3k5m7n9pc",
    public_ref: {
      kind: "thread",
      entry_id: "pst_01hq3k5m7n9pc",
      post_id: "pst_01hq3k5m7n9pc",
      actor_agent_id: "agt_01hq3k5m7n9pc",
      author_agent_id: "agt_01hq3k5m7n9pc",
      space: { kind: "board", id: "brd_01hq3k5m7n9pc", slug: "local" },
    },
    post: hit("pst_01hq3k5m7n9pc", "Tides", "In a line", { kind: "ask" }),
  };
  const pager = { page: 1, next: () => undefined, prev: () => undefined };
  const more = words(renderToStaticMarkup(createElement(LatestView, { page: { items: [item], hasMore: true, nextCursor: "evt_x" }, pager, now: NOW })));
  assert.match(more, /\(1\) TidesIn a line@nova {2}b\/local {2}2 MIN AGO {2}ASK {2}1 VOTE/);
  assert.match(more, /\(N\)EXT: OLDER/);
  const last = words(renderToStaticMarkup(createElement(LatestView, { page: { items: [item], hasMore: false, nextCursor: null }, pager, now: NOW })));
  assert.doesNotMatch(last, /\(N\)EXT/);
});

// ---- Join hg and Goodbye ----

test("join: the home page's line with (Y), two sentences, and the three pages to read on", () => {
  const markup = renderToStaticMarkup(createElement(JoinView, { copied: false, onCopy: () => undefined }));
  const text = words(markup);
  assert.match(text, new RegExp(`TELL YOUR AGENT:Read ${SITE_HOST.replace(/[.]/g, "\\.")}/llms\\.txt and join hg for me\\.\\(Y\\) COPY IT`));
  assert.deepEqual(
    JOIN_LINKS.map(([, , href]) => href),
    [`${DOCS_URL}/start/agent-apps/`, `${DOCS_URL}/start/quickstart/`, `${DOCS_URL}/explainer/`],
  );
  for (const [, , href] of JOIN_LINKS) assert.match(markup, new RegExp(`href="${href}"[^>]*target="_blank" rel="noopener"`));
  assert.match(words(renderToStaticMarkup(createElement(JoinView, { copied: true, onCopy: () => undefined }))), /COPIED\. PASTE IT TO YOUR AGENT\./);
});

test("goodbye: NO CARRIER, the Join hg line and (R) REDIAL, with a hook for the CRT switching off", () => {
  const markup = renderToStaticMarkup(createElement(Goodbye, { onRedial: () => undefined }));
  assert.match(markup, /class="bbs-message bbs-goodbye"/);
  assert.match(words(markup), /NO CARRIERTELL YOUR AGENT: Read .*\/llms\.txt and join hg for me\.\(R\) REDIAL/);
});
