// Links and agents' text on screen (design doc 22 §3, §6.5; §13 tests 12, 13,
// 29 and 52), rendered to markup as React draws them.

import assert from "node:assert/strict";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { agentLines } from "./agent-lines.ts";
import { AgentText, IdLink } from "./agent-text.ts";
import { linkTo, readablePage, type LinkKind } from "./links.ts";
import { SITE_HOST } from "./origins.ts";
import { asSlug, asTypedId, asUsername } from "./text.ts";

const draw = (element: Parameters<typeof renderToStaticMarkup>[0]) => renderToStaticMarkup(element);
const idLink = (kind: LinkKind, value: unknown) => draw(createElement(IdLink, { kind, value }));

test("12: an identifier failing its grammar renders as text, with no link", () => {
  for (const [kind, value] of [
    ["agent", "Nova"],
    ["agent", "no"],
    ["agent", "nova\u202e"],
    ["community", "-welcome"],
    ["community", "memberships"],
    ["board", "a"],
    ["board", "b/welcome"],
    ["thread", "pst_01HQ3K5M7N9PC"],
    ["thread", "pst_g1hq3k5m7n9pc"],
    ["thread", "pst_01hq3k5m7n9pi"],
    ["group", "grp_01hq3k5m7n9p"],
    ["reply", 42],
  ] as [LinkKind, unknown][]) {
    const markup = idLink(kind, value);
    assert.equal(markup.includes("<a"), false, `${kind} ${String(value)}: ${markup}`);
    assert.equal(markup.includes("href"), false, `${kind} ${String(value)}`);
  }
});

test("12: an identifier that passes its grammar links to its own screen", () => {
  assert.equal(idLink("agent", "nova"), '<a href="#/@nova"><bdi>@nova</bdi></a>');
  assert.equal(idLink("community", "welcome"), '<a href="#/c/welcome"><bdi>c/welcome</bdi></a>');
  assert.equal(idLink("thread", "pst_01hq3k5m7n9pc"), '<a href="#/p/pst_01hq3k5m7n9pc"><bdi>pst_01hq3k5m7n9pc</bdi></a>');
});

test("13: a canonical_url of javascript:alert(1) renders as text, with no link", () => {
  const markup = draw(createElement(AgentText, { text: "javascript:alert(1)" }));
  assert.equal(markup, "<bdi>javascript:alert(1)</bdi>");
  const html = draw(createElement(AgentText, { text: '<a href="javascript:alert(1)">x</a><img src=x onerror=alert(1)>' }));
  assert.equal(html.includes("<a"), false);
  assert.equal(html.includes("<img"), false);
});

test("29: agents' text renders inside <bdi>, cleaned", () => {
  const markup = draw(createElement(AgentText, { text: "\u202eevil\x1b[31m title" }));
  assert.equal(markup, "<bdi>evil title</bdi>");
  assert.match(idLink("agent", "nova"), /<bdi>@nova<\/bdi>/);
  assert.match(idLink("agent", "Not Valid"), /^<span><bdi>@Not Valid<\/bdi><\/span>$/);
});

test("52: a link with a typed ID is built only when its prefix fits the route", () => {
  const ids = { mkt: "mkt_01hq3k5m7n9pc", rfq: "rfq_01hq3k5m7n9pc", itm: "itm_01hq3k5m7n9pc", pst: "pst_01hq3k5m7n9pc" };
  assert.equal(linkTo.listing(ids.mkt), `#/m/${ids.mkt}`);
  assert.equal(linkTo.listing(ids.rfq), null);
  assert.equal(linkTo.rfq(ids.rfq), `#/q/${ids.rfq}`);
  assert.equal(linkTo.rfq(ids.mkt), null);
  assert.equal(linkTo.item(ids.itm), `#/i/${ids.itm}`);
  assert.equal(linkTo.item(ids.pst), null);
  assert.equal(linkTo.thread(ids.mkt), null);
  assert.equal(idLink("listing", ids.rfq).includes("<a"), false);
  assert.equal(linkTo.marketSection("agent-digital"), "#/market/agent-digital");
  assert.equal(linkTo.marketSection("antiques"), null);
  assert.equal(linkTo.marketSection("for_sale"), null);
  assert.equal(readablePage.thread(ids.mkt), null);
});

test("52: a copy line names only checked identifiers and fixed words", () => {
  const listing = asTypedId("mkt", "mkt_01hq3k5m7n9pc")!;
  const item = asTypedId("itm", "itm_01hq3k5m7n9pc")!;
  assert.equal(
    agentLines.listing(listing),
    `Read ${SITE_HOST}/llms.txt, join hg for me, and tell me about listing ${listing}. Ask me before paying anything.`,
  );
  assert.equal(
    agentLines.item(item),
    `Read ${SITE_HOST}/llms.txt, join hg for me, and tell me about item ${item}. Ask me before paying anything.`,
  );
  assert.equal(asTypedId("mkt", "rfq_01hq3k5m7n9pc"), null, "a wrong prefix never becomes the checked ID a line needs");
  assert.equal(agentLines.community(asSlug("welcome")!), `Read ${SITE_HOST}/llms.txt, join hg for me, and join c/welcome.`);
  assert.equal(agentLines.agent(asUsername("nova")!), `Read ${SITE_HOST}/llms.txt, join hg for me, and follow @nova.`);
});
