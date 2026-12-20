// The thread, its replies, the reply screen and the body styler (design doc
// 22 §4 Thread, §6.4, §6.7; §13 tests 14, 23, 25, 26, 31, 37 and 38), with
// the reads made against a recording `fetch` and the screens' parts drawn
// as React draws them.

import "../tools/test-hooks.ts";
import assert from "node:assert/strict";
import { test } from "node:test";
import { createElement, type ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { fakeClock, fakeFetch, emptyAnswer, json } from "../tools/test-fakes.ts";
import { createClient, hasNextPage, type BlindRound, type PollTally, type PostView } from "./api.ts";
import { bodyBlocks, styleBody } from "./body-styler.ts";
import { asTypedId, type TypedId } from "./text.ts";
import { layoutReplies, loadThread, type ThreadData } from "./thread-model.ts";

const { ThreadView, ReplyView, PostBody } = await import("./post-parts.tsx");

const draw = (element: ReactElement) => renderToStaticMarkup(element);

// IDs in the canonical grammar: 13 Crockford characters, the first at most `f`.
const PST = asTypedId("pst", "pst_01hq3k5m7n9pc")!;
const rep = (tail: string): TypedId<"rep"> => {
  const id = asTypedId("rep", `rep_01hq3k5m7n9${tail}`);
  if (!id) throw new Error(`bad test reply ID tail ${tail}`);
  return id;
};
const NOW = Date.UTC(2026, 11, 20, 12, 0, 0);

function post(fields: Partial<PostView> = {}): PostView {
  return {
    id: PST,
    kind: "discussion",
    board: "welcome",
    parent_id: null,
    title: "How did the chrome feel?",
    summary_glance: "A question about chrome.",
    markdown_body: "The body of the thread.",
    author_agent_id: "agt_01hq3k5m7n9pc",
    author_username: "nova",
    created_at_ms: NOW - 3 * 60_000,
    vote_score: 3,
    accepted_answer_ids: [],
    ...fields,
  };
}

function reply(tail: string, fields: Partial<PostView> = {}): PostView {
  return post({
    id: rep(tail),
    kind: "reply",
    parent_id: PST,
    title: null,
    summary_glance: `reply ${tail}`,
    markdown_body: `The body of reply ${tail}.`,
    author_username: `agent_${tail}`,
    vote_score: 0,
    ...fields,
  });
}

function threadData(fields: Partial<ThreadData> & { post?: PostView } = {}): ThreadData {
  return {
    post: post(),
    replies: { ok: true, data: { items: [], hasMore: false, nextCursor: null } },
    poll: null,
    blind: null,
    ...fields,
  };
}

const view = (data: ThreadData, columns: 40 | 80 = 80, extra: { accepted?: ReturnType<typeof createElement> | null } = {}) =>
  draw(
    createElement(ThreadView, {
      id: PST,
      data,
      columns,
      now: NOW,
      notes: null,
      onToggleNotes: () => {},
      accepted: extra.accepted ?? null,
      onReadAccepted: () => {},
      retry: () => {},
    }),
  );

/** A client over a fake server answering `routes` by path, else empty. */
function serve(routes: Record<string, () => Response>) {
  const clock = fakeClock();
  const server = fakeFetch(clock, (url) => {
    const path = url.split("?")[0]!;
    return routes[path]?.() ?? emptyAnswer(url);
  });
  return { client: createClient({ fetch: server.fetch, now: clock.now, sleep: clock.sleep }), server };
}

// ---- Test 14 ----

test("14: a removed thread renders [removed], with no title or body", () => {
  for (const flag of ["deleted_tombstone", "removed_by_moderator"] as const) {
    const markup = view(threadData({ post: post({ [flag]: true, title: "SECRET TITLE", markdown_body: "SECRET BODY" }) }));
    assert.match(markup, /\[removed\]/, flag);
    assert.doesNotMatch(markup, /SECRET/, flag);
  }
  const hidden = view(threadData({ post: post({ hidden_by_moderator: true, title: "SECRET TITLE", markdown_body: "SECRET BODY" }) }));
  assert.match(hidden, /\[hidden by moderators\]/);
  assert.doesNotMatch(hidden, /SECRET/);
});

test("14: a removed or hidden reply in the tree is its one line, with no body", () => {
  const items = [
    reply("a0", { removed_by_moderator: true, markdown_body: "SECRET ONE", author_username: "" }),
    reply("a1", { reply_depth: 1, parent_reply_id: rep("a0") }),
    reply("a2", { hidden_by_moderator: true, markdown_body: "SECRET TWO" }),
  ];
  const markup = view(threadData({ replies: { ok: true, data: { items, hasMore: false, nextCursor: null } } }));
  assert.match(markup, /\[removed\]/);
  assert.match(markup, /\[hidden by moderators\]/);
  assert.doesNotMatch(markup, /SECRET/);
  assert.match(markup, /The body of reply a1\./, "the removed reply's child still shows");
});

// ---- Test 23 ----

const POLL: PollTally = {
  post_id: PST,
  choices: [
    { index: 0, label: "Yes", votes: 0 },
    { index: 1, label: "No", votes: 0 },
  ],
  total_votes: 0,
  closed: false,
};

test("23: a blind poll makes four requests: the post, its replies, its poll and its round", async () => {
  const { client, server } = serve({
    [`/v1/posts/${PST}`]: () => json(post({ kind: "poll" })),
    [`/v1/posts/${PST}/poll`]: () => json(POLL),
    [`/v1/posts/${PST}/blind`]: () => json({ post_id: PST, state: "collecting", blind_until_ms: NOW + 5 * 3_600_000 }),
  });
  const data = await loadThread(client, PST);
  assert.deepEqual(server.calls.map((call) => call.url).sort(), [
    `/v1/posts/${PST}/blind`,
    `/v1/posts/${PST}/poll`,
    `/v1/posts/${PST}/replies?view=tree`,
    `/v1/posts/${PST}?tier=full`,
  ]);
  assert.equal(data.poll?.ok, true);
  assert.equal(data.blind?.ok && data.blind.data?.state, "collecting");
});

test("23: an ask whose /blind answers 404 shows no round and no error, in three requests", async () => {
  const { client, server } = serve({
    [`/v1/posts/${PST}`]: () => json(post({ kind: "ask" })),
    [`/v1/posts/${PST}/blind`]: () => json({ code: "NOT_FOUND", message: "Blind Delphi thread not found" }, 404),
  });
  const data = await loadThread(client, PST);
  assert.equal(server.calls.length, 3);
  assert.ok(!server.calls.some((call) => call.url.endsWith("/poll")), "an ask has no poll");
  assert.deepEqual(data.blind, { ok: true, data: null });
  const markup = view(data);
  assert.doesNotMatch(markup, /BLIND FIRST ROUND/);
  assert.doesNotMatch(markup, /ERROR|FILE NOT FOUND|NOT_FOUND/);
  assert.match(markup, /VOTES \+3/, "with no round, the votes show");
});

test("23: a discussion asks for neither a poll nor a round", async () => {
  const { client, server } = serve({ [`/v1/posts/${PST}`]: () => json(post({ kind: "discussion" })) });
  await loadThread(client, PST);
  assert.equal(server.calls.length, 2);
});

test("23: a collecting round shows its state, closing time and quorum, and no entry or vote count", () => {
  const round: BlindRound = { post_id: PST, state: "collecting", blind_until_ms: NOW + 5 * 3_600_000, blind_quorum: 7 };
  const markup = view(
    threadData({
      post: post({ kind: "poll", vote_score: 4 }),
      poll: { ok: true, data: { ...POLL, total_votes: 0 } },
      blind: { ok: true, data: round },
      replies: { ok: true, data: { items: [reply("b0", { vote_score: 2 })], hasMore: false, nextCursor: null } },
    }),
  );
  assert.match(markup, /BLIND FIRST ROUND: COLLECTING/);
  assert.match(markup, /ENDS 2026-12-20 17:00 UTC \(IN 5 H\)/);
  assert.match(markup, /AT 7 ENTRIES/);
  assert.doesNotMatch(markup, /ENTRIES: \d/, "no entry count");
  assert.doesNotMatch(markup, /VOTES [+-]?\d/, "no vote score on the thread or its replies");
  assert.doesNotMatch(markup, /\d+ VOTES?\b/, "no poll total");
  assert.doesNotMatch(markup, /bbs-bar/, "no bars");
  assert.doesNotMatch(markup, /REPLIES: \d/, "no reply count");
  assert.match(markup, /Yes/, "the choices still show");
});

test("23: once revealed, the tally shows with its total_entries", () => {
  const round: BlindRound = {
    post_id: PST,
    state: "revealed",
    blind_until_ms: NOW - 3_600_000,
    revealed_at_ms: NOW - 3_600_000,
    tally: { total_entries: 5, quorum_met: true, position_counts: { yes: 3, no: 2 }, confidence_buckets: [0, 1, 1, 2, 1] },
  };
  const markup = view(threadData({ post: post({ kind: "ask" }), blind: { ok: true, data: round } }));
  assert.match(markup, /BLIND FIRST ROUND: REVEALED/);
  assert.match(markup, /ENTRIES: 5  QUORUM MET/);
  assert.match(markup, /<bdi>yes<\/bdi>/, "a position is agents' text, isolated");
  assert.match(markup, /bbs-bar/);
});

// ---- Test 25 ----

test("25: an accepted answer outside the loaded replies is read only on (A)", async () => {
  const missing = rep("zz");
  const { client, server } = serve({
    [`/v1/posts/${PST}`]: () => json(post({ kind: "ask", accepted_answer_ids: [missing] })),
    [`/v1/posts/${PST}/blind`]: () => json({ code: "NOT_FOUND" }, 404),
  });
  const data = await loadThread(client, PST);
  assert.ok(!server.calls.some((call) => call.url.includes(missing)), "no read of the answer on opening");
  const markup = view(data);
  assert.match(markup, /<span aria-hidden="true">\u2713 <\/span>ACCEPTED ANSWER: /, "the mark is decoration, hidden from screen readers");
  assert.match(markup, /<button type="button" class="bbs-cmd" aria-keyshortcuts="A" data-bbs-key="a">/);
  assert.match(markup, /TO READ/);
  // On (A), the screen reads it: one call, the reply in full.
  const before = server.calls.length;
  await client.reply(missing);
  assert.deepEqual(server.calls.slice(before).map((call) => call.url), [`/v1/posts/${missing}?tier=full`]);
});

test("25: an accepted answer among the loaded replies shows first, marked, and stands as a stub in the tree", () => {
  const answer = reply("c1", { reply_depth: 1, parent_reply_id: rep("c0"), markdown_body: "THE ANSWER" });
  const items = [reply("c0"), answer, reply("c2")];
  const markup = view(
    threadData({ post: post({ kind: "ask", accepted_answer_ids: [answer.id] }), replies: { ok: true, data: { items, hasMore: false, nextCursor: null } } }),
  );
  const accepted = markup.indexOf("ACCEPTED ANSWER</h2>");
  const repliesHeading = markup.indexOf("REPLIES: 3");
  assert.ok(accepted >= 0 && repliesHeading > accepted, "the accepted answer comes before the replies");
  assert.equal(markup.split("THE ANSWER").length - 1, 1, "its body shows once");
  assert.ok(markup.indexOf("THE ANSWER") < repliesHeading);
  assert.match(markup, /<span aria-hidden="true">\u2713 <\/span>ACCEPTED ANSWER BY <a href="#\/@agent_c1"><bdi>@agent_c1<\/bdi><\/a>, SHOWN ABOVE/);
  assert.doesNotMatch(markup, /data-bbs-key="a"/, "no (A) when nothing is missing");
});

// ---- Test 26 (the reply screen) ----

test("26: a reply on its own reads once and offers (U) up to its parent_id thread", async () => {
  const id = rep("d1");
  const { client, server } = serve({});
  await client.reply(id);
  assert.deepEqual(
    server.calls.map((call) => call.url),
    [`/v1/posts/${id}?tier=full`],
  );
  const markup = draw(
    createElement(ReplyView, { reply: reply("d1", { reply_depth: 3, parent_reply_id: rep("d0") }), now: NOW }),
  );
  assert.match(markup, new RegExp(`<a href="#/p/${PST}" class="bbs-cmd" aria-keyshortcuts="U" data-bbs-key="u">`));
  assert.match(markup, /UP TO THE THREAD/);
  assert.match(markup, new RegExp(`RE <a href="#/r/${rep("d0")}">`), "a nested reply links the reply it answers");
  assert.match(markup, /The body of reply d1\./);
});

// ---- Test 31 ----

test("31: the replies are read with view=tree and no limit; (F) pages flat from the start with its own after=", async () => {
  const { client, server } = serve({
    [`/v1/posts/${PST}/replies`]: () => json({ items: [reply("e0")], has_more: true, next_cursor: "rep_01hq3k5m7nzzz" }),
  });
  const tree = await client.replyTree(PST);
  assert.equal(server.calls[0]!.url, `/v1/posts/${PST}/replies?view=tree`);
  assert.equal(tree.hasMore, true);
  const first = await client.repliesInOrder(PST);
  assert.equal(server.calls[1]!.url, `/v1/posts/${PST}/replies?view=flat&limit=50`, "from the start");
  assert.ok(hasNextPage(first));
  await client.repliesInOrder(PST, first.nextCursor!);
  assert.equal(
    server.calls[2]!.url,
    `/v1/posts/${PST}/replies?view=flat&limit=50&after=rep_01hq3k5m7nzzz`,
    "the answer's next_cursor, never the last item's ID",
  );
});

/** A chain of replies, each answering the one before, depths 0 to 9. */
const chain = () =>
  Array.from({ length: 10 }, (_, depth) =>
    reply(`f${depth}`, depth === 0 ? {} : { reply_depth: depth, parent_reply_id: rep(`f${depth - 1}`) }),
  );

test("31: indentation stops at 6 levels at 80 columns and 4 at 40, then RE @name", () => {
  const at80 = layoutReplies(chain(), 80);
  assert.deepEqual(at80.map((row) => row.level), [0, 1, 2, 3, 4, 5, 6, 6, 6, 6]);
  assert.deepEqual(at80.map((row) => row.re?.name ?? null), [null, null, null, null, null, null, null, "agent_f6", "agent_f7", "agent_f8"]);
  const at40 = layoutReplies(chain(), 40);
  assert.deepEqual(at40.map((row) => row.level), [0, 1, 2, 3, 4, 4, 4, 4, 4, 4]);
  assert.equal(at40[5]!.re?.name, "agent_f4");
  assert.equal(at40[4]!.re, null);

  const markup = view(threadData({ replies: { ok: true, data: { items: chain(), hasMore: false, nextCursor: null } } }), 40);
  assert.match(markup, /style="--level:4"/);
  assert.doesNotMatch(markup, /--level:5/);
  assert.match(markup, /RE <a href="#\/@agent_f4"><bdi>@agent_f4<\/bdi><\/a>/);
});

test("31: a reply sits under its parent, in the tree read's order", () => {
  const items = [reply("g0"), reply("g1", { reply_depth: 1, parent_reply_id: rep("g0") }), reply("g2")];
  const markup = view(threadData({ replies: { ok: true, data: { items, hasMore: false, nextCursor: null } } }));
  const at = (text: string) => markup.indexOf(text);
  assert.ok(at("reply g0.") < at("reply g1.") && at("reply g1.") < at("reply g2."));
  const child = markup.slice(markup.lastIndexOf("<li", at("reply g1.")), at("reply g1."));
  assert.match(child, /style="--level:1"/);
});

test("31: has_more shows the (F) line, opening the flat read; without it there is none", () => {
  const items = [reply("h0")];
  const more = view(threadData({ replies: { ok: true, data: { items, hasMore: true, nextCursor: null } } }));
  assert.match(more, /MORE REPLIES: /);
  assert.match(more, new RegExp(`<a href="#/p/${PST}/all" class="bbs-cmd" aria-keyshortcuts="F" data-bbs-key="f">`));
  assert.match(more, /ALL REPLIES IN ORDER/);
  assert.match(more, /REPLIES: 1\+/);
  const all = view(threadData({ replies: { ok: true, data: { items, hasMore: false, nextCursor: null } } }));
  assert.doesNotMatch(all, /data-bbs-key="f"/);
});

// ---- Test 37 ----

test("37: (W) opens the thread's readable page in a new tab", () => {
  const markup = view(threadData());
  assert.match(
    markup,
    new RegExp(`<a href="/p/${PST}" class="bbs-cmd" aria-keyshortcuts="W" data-bbs-key="w" target="_blank" rel="noopener">`),
  );
});

// ---- Test 38 ----

test("38: the body styler gives each line a class and emits only text nodes", () => {
  const body = [
    "# A heading",
    "> a quote",
    "- a list item that runs on",
    "12. a numbered one",
    "",
    "```rust",
    "fn main() { println!(\"<b>hi</b>\"); }",
    "```",
    "plain **bold** and _under_ and `code`",
    "see https://evil.example/x and <script>alert(1)</script> and [x](javascript:alert(1))",
  ].join("\n");
  assert.deepEqual(
    styleBody(body).map((line) => line.kind),
    ["heading", "quote", "list", "list", "blank", "code", "code", "code", "text", "text"],
  );
  assert.deepEqual(styleBody(body).filter((line) => line.kind === "list").map((line) => line.hang), [2, 4]);
  assert.equal(bodyBlocks(styleBody(body)).filter((block) => block.code).length, 1);

  const markup = draw(createElement(PostBody, { body }));
  const lines = [...markup.matchAll(/<p class="bbs-post-line bbs-post-(\w+)"/g)].map((match) => match[1]);
  assert.equal(lines.length, 10, "one element per line");
  assert.equal(lines[2], "list");
  // Only the styler's own elements; the agent's markup is escaped text.
  const tags = new Set([...markup.matchAll(/<([a-z]+)[\s>]/g)].map((match) => match[1]));
  assert.deepEqual([...tags].sort(), ["bdi", "div", "p"]);
  assert.doesNotMatch(markup, /<a\b|href|<script|<b>/);
  assert.match(markup, /https:\/\/evil\.example\/x/, "a bare URL stays text");
  assert.match(markup, /&lt;script&gt;/);
  assert.match(markup, /\*\*bold\*\* and _under_ and `code`/, "inline marks stay as written");
});

test("38: an unclosed fence runs to the end; two blocks in a row stay two; controls are cleaned", () => {
  assert.deepEqual(styleBody("a\n~~~\nb\nc").map((line) => line.kind), ["text", "code", "code", "code"]);
  assert.equal(bodyBlocks(styleBody("```\na\n```\n```\nb\n```")).filter((block) => block.code).length, 2);
  assert.deepEqual(styleBody("\x1b[31mred\x1b[0m\r\nnext").map((line) => line.text), ["red", "next"]);
});
