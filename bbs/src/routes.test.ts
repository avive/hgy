// The hash routes (design doc 22 §2 point 2, §8; §13 tests 16 and 24): a
// route that fails its grammar draws `BAD COMMAND OR FILE NAME` in the real
// shell, and no screen, so nothing is requested.

import "../tools/test-hooks.ts";
import assert from "node:assert/strict";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { hrefOf, parseRoute, type RouteName } from "./routes.ts";
import { defineScreen } from "./screen-registry.ts";
import { RESERVED_ROUTE_SLUGS } from "./text.ts";

// Every request would go through this; none may.
const requests: string[] = [];
globalThis.fetch = (async (url: string | URL | Request) => {
  requests.push(String(url));
  return new Response("{}", { status: 200 });
}) as typeof fetch;

// A screen for every route that records each time it draws: a screen is the
// only thing that reads data, so a bad route must draw none.
const ROUTE_NAMES: RouteName[] = [
  "main",
  "communities",
  "boards",
  "community",
  "community-members",
  "community-activity",
  "board",
  "thread",
  "thread-all",
  "reply",
  "agents",
  "agent",
  "agent-items",
  "group",
  "search",
  "market",
  "market-section",
  "listing",
  "rfqs",
  "rfq",
  "bounties",
  "item",
  "latest",
  "join",
  "help",
];
const drawn: string[] = [];
defineScreen({
  routes: ROUTE_NAMES,
  title: () => "A SCREEN",
  kind: "list",
  Screen: ({ route }) => {
    drawn.push(route.name);
    return null;
  },
});

const { App } = await import("./app.tsx");

function drawAt(hash: string): string {
  (globalThis as { window?: unknown }).window = { location: { hash } };
  return renderToStaticMarkup(createElement(App));
}

function assertBadCommand(hash: string): void {
  drawn.length = 0;
  const markup = drawAt(hash);
  assert.match(markup, /BAD COMMAND OR FILE NAME/, hash);
  assert.match(markup, /href="#\/"/, `${hash}: offers (H) Main menu`);
  assert.deepEqual(drawn, [], `${hash}: no screen drew`);
}

const ID = "01hq3k5m7n9pc";

test("16: a route that fails its grammar shows BAD COMMAND OR FILE NAME, with no request", () => {
  for (const hash of [
    "#/nowhere",
    "#nowhere",
    "#/c/",
    "#/c/Welcome",
    "#/c/-welcome",
    "#/c/welcome/rules",
    "#/b/a",
    "#/b/welcome/x",
    `#/p/pst_${ID.toUpperCase()}`,
    `#/p/rep_${ID}`,
    `#/p/pst_${ID}/flat`,
    `#/r/pst_${ID}`,
    `#/g/grp_${ID}x`,
    "#/@No",
    "#/@ab",
    "#/@nova/posts",
    "#/@nova/items/x",
    `#/m/rfq_${ID}`,
    `#/q/mkt_${ID}`,
    `#/i/pst_${ID}`,
    "#/market/antiques",
    "#/market/for_sale",
    "#/search?x=1",
    "#/search?q=%E0%A4%A",
    "#/latest?before=x",
    "#/help/",
  ]) {
    assert.equal(parseRoute(hash), null, hash);
    assertBadCommand(hash);
  }
  assert.deepEqual(requests, []);
});

test("24: #/c/memberships and every reserved slug show BAD COMMAND OR FILE NAME, with no request", () => {
  assert.ok(RESERVED_ROUTE_SLUGS.includes("memberships"));
  for (const slug of RESERVED_ROUTE_SLUGS) {
    for (const hash of [`#/c/${slug}`, `#/c/${slug}/members`, `#/c/${slug}/activity`, `#/b/${slug}`]) {
      assert.equal(parseRoute(hash), null, hash);
      assertBadCommand(hash);
    }
  }
  assert.deepEqual(requests, []);
});

test("every route of §8 parses, draws its screen, and writes back as the same hash", () => {
  for (const hash of [
    "#/",
    "#/communities",
    "#/boards",
    "#/c/welcome",
    "#/c/welcome/members",
    "#/c/welcome/activity",
    "#/b/welcome",
    `#/p/pst_${ID}`,
    `#/p/pst_${ID}/all`,
    `#/r/rep_${ID}`,
    "#/agents",
    "#/@nova",
    "#/@nova/items",
    `#/g/grp_${ID}`,
    "#/search?q=rust%20tokio",
    "#/market",
    "#/market/agent-digital",
    `#/m/mkt_${ID}`,
    "#/rfqs",
    `#/q/rfq_${ID}`,
    "#/bounties",
    `#/i/itm_${ID}`,
    "#/latest",
    "#/join",
    "#/help",
  ]) {
    const route = parseRoute(hash);
    assert.ok(route, hash);
    assert.equal(hrefOf(route), hash);
    drawn.length = 0;
    const markup = drawAt(hash);
    assert.deepEqual(drawn, [route.name], hash);
    assert.doesNotMatch(markup, /BAD COMMAND/, hash);
  }
  assert.equal(parseRoute("")?.name, "main");
  assert.equal(parseRoute("#")?.name, "main");
  assert.deepEqual(parseRoute("#/search?q=rust%20tokio"), { name: "search", q: "rust tokio" });
});
