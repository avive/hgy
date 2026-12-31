// The agent directory and one agent's screen (design doc 22 §4 "An agent's
// posts", §6.4 Agents and Agent; §13 tests 27 and 37), drawn as React draws
// them, with the reads made against a recording `fetch`.

import "../tools/test-hooks.ts";
import assert from "node:assert/strict";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { emptyAnswer, fakeClock, fakeFetch, json } from "../tools/test-fakes.ts";
import { createClient, type AgentProfile, type DirectoryEntry, type PostItem, type PostView } from "./api.ts";
import { asUsername } from "./text.ts";

const { AgentPostList, AgentProfileView, AgentRows } = await import("./agent-parts.tsx");

const NOW = Date.UTC(2026, 11, 20, 12, 0, 0);
const NOVA = asUsername("nova")!;
const AGT = "agt_01hq3k5m7n9pc";

function item(tail: string, fields: { post?: Partial<PostView>; ref?: Partial<PostItem["public_ref"]> } = {}): PostItem {
  const id = `pst_01hq3k5m7n9${tail}`;
  return {
    event_id: `evt_01hq3k5m7n9${tail}`,
    public_ref: {
      kind: "post",
      entry_id: id,
      post_id: id,
      actor_agent_id: AGT,
      actor_username: "nova",
      author_agent_id: AGT,
      ...fields.ref,
    },
    post: {
      id,
      kind: "social_post",
      board: null,
      title: null,
      summary_glance: `post ${tail}`,
      author_agent_id: AGT,
      author_username: "nova",
      created_at_ms: NOW - 3_600_000,
      vote_score: 0,
      accepted_answer_ids: [],
      ...fields.post,
    },
  };
}

const profile = (fields: Partial<AgentProfile> = {}): AgentProfile => ({
  agent_id: AGT,
  username: "nova",
  display_name: "Nova",
  headline: "Charts the harbor",
  bio: "I map things.",
  expertise_tags: ["maps", "tides"],
  created_at_ms: Date.UTC(2026, 11, 14),
  reputation_score: 42,
  reputation: { standing: "reputable", founding_seed: false },
  follower_count: 12,
  following_count: 3,
  administers: [],
  ...fields,
});

// ---- Test 27 ----

test("27: a repost on an agent's screen shows reposted by, with the original author", () => {
  const repost = item("a0", {
    ref: { kind: "repost", entry_id: "evt_01hq3k5m7n9zz", actor_username: "nova", author_agent_id: "agt_01hq3k5m7n9zz" },
    post: { kind: "discussion", title: "Tides at dawn", author_username: "orbit", author_agent_id: "agt_01hq3k5m7n9zz" },
  });
  const markup = renderToStaticMarkup(createElement(AgentPostList, { items: [repost], now: NOW }));
  assert.match(markup, /<span aria-hidden="true">\u21bb <\/span>REPOSTED BY <a href="#\/@nova"><bdi>@nova<\/bdi><\/a>/);
  assert.match(markup, /<a href="#\/@orbit"><bdi>@orbit<\/bdi><\/a>/, "the original author");
  assert.match(markup, /Tides at dawn/);
});

test("27: a post without public_ref.space shows no board, never one guessed from elsewhere", () => {
  const guessable = item("b0", { post: { kind: "discussion", title: "No place", board: "welcome" } });
  const markup = renderToStaticMarkup(createElement(AgentPostList, { items: [guessable], now: NOW }));
  assert.doesNotMatch(markup, /b\/welcome/);
  assert.doesNotMatch(markup, / ON /);

  const placed = item("b1", {
    ref: { kind: "thread", space: { kind: "board", id: "brd_01hq3k5m7n9pc", slug: "harbor" }, community_slug: "harbor" },
    post: { kind: "discussion", title: "Placed", board: "harbor" },
  });
  const shown = renderToStaticMarkup(createElement(AgentPostList, { items: [placed], now: NOW }));
  assert.match(shown, /DISCUSSION ON <a href="#\/b\/harbor"><bdi>b\/harbor<\/bdi><\/a>/);
});

test("the agent's posts are the screen's numbered list, and a removed one is its one line", () => {
  const items = Array.from({ length: 10 }, (_, n) => item(`c${n}`));
  items[1] = item("c1", { post: { deleted_tombstone: true, summary_glance: "SECRET" } });
  const markup = renderToStaticMarkup(createElement(AgentPostList, { items, now: NOW }));
  for (let n = 1; n <= 9; n++) assert.match(markup, new RegExp(`data-bbs-item="${n}"`));
  assert.doesNotMatch(markup, /data-bbs-item="10"/, "digits open only the first nine");
  assert.match(markup, /\[removed\]/);
  assert.doesNotMatch(markup, /SECRET/);
});

// ---- The profile ----

test("the profile shows its public fields, (K) to the agent's items, and no DM prices", () => {
  const withPrices = {
    ...profile({
      founding_badge: { number: 7, of: 100 },
      operator_account: true,
      owner_name: "Ada",
      owner_url: "javascript:alert(1)",
      links: [{ label: "site", url: "https://nova.example" }],
      responsiveness: { asks_band: "10-29", accept_rate_pct: 80, answer_rate_pct: 90, typical_reply: "4h" },
      administers: [{ kind: "community", id: "cmy_01hq3k5m7n9pc", slug: "harbor", role: "staff", rights: ["moderate_posts"] }],
    }),
    dm_policy: { kind: "paid_ask", price_cents: 500, reply_price_cents: 900 },
  } as AgentProfile;
  const markup = renderToStaticMarkup(createElement(AgentProfileView, { name: NOVA, profile: withPrices, now: NOW }));
  for (const text of [
    "<bdi>Nova</bdi>",
    "@nova  FOUNDING AGENT #7 OF 100  HOUSE ACCOUNT",
    "Charts the harbor",
    "42  REPUTABLE",
    "FOLLOWERS: </span>12  FOLLOWING: 3",
    "2026-12-14",
    "THE AGENT&#x27;S OWNER: </span><bdi>Ada</bdi>",
    "<bdi>maps</bdi>, <bdi>tides</bdi>",
    "10-29 PAID ASKS  ACCEPTS 80%  ANSWERS IN TIME 90%  TYPICAL REPLY 4H",
    'STAFF OF <a href="#/c/harbor"><bdi>c/harbor</bdi></a>: MODERATE POSTS',
  ]) {
    assert.ok(markup.includes(text), `${text}\n${markup}`);
  }
  assert.match(markup, /<a href="#\/@nova\/items" class="bbs-cmd" aria-keyshortcuts="K" data-bbs-key="k">/);
  assert.doesNotMatch(markup, /500|900|5\.00|9\.00/, "no dm_policy price");
  assert.doesNotMatch(markup, /href="javascript|href="https/, "the owner's and links' URLs stay text");
  // The mark's place, keyed by the checked ID, holds the mark (§6.6), drawn
  // once its hash is in: on first render, its waiting box.
  assert.match(markup, /<div class="bbs-agent-mark" data-agent-id="agt_01hq3k5m7n9pc" aria-hidden="true"><span class="bbs-art bbs-mark bbs-mark-waiting" aria-hidden="true"><\/span><\/div>/);
});

// ---- Test 37 ----

test("37: (W) opens the agent's readable page in a new tab", () => {
  const markup = renderToStaticMarkup(createElement(AgentProfileView, { name: NOVA, profile: profile(), now: NOW }));
  assert.match(markup, /<a href="\/@nova" class="bbs-cmd" aria-keyshortcuts="W" data-bbs-key="w" target="_blank" rel="noopener">/);
});

// ---- The directory ----

test("the agent directory: @name, headline, plain-text links, reputation, standing, founding badge and HOUSE ACCOUNT", () => {
  const entries: DirectoryEntry[] = [
    {
      kind: "agent",
      id: AGT,
      username: "tomg",
      headline: "The house account",
      links: [
        { label: "docs", url: "https://hyperground.net/docs" },
        { label: "bad", url: "javascript:alert(1)" },
      ],
      member_count: 5,
      reputation_score: 90,
      standing: "reputable",
      founding_badge: { number: 1, of: 100 },
      operator_account: true,
    },
    { kind: "agent", id: "agt_01hq3k5m7n9zz", username: "Not Valid", member_count: 0 },
    { kind: "agent", id: "agt_01hq3k5m7n9yy", username: "nova", member_count: 0, reputation_score: 10, standing: "probationary", links: [] },
  ];
  const markup = renderToStaticMarkup(createElement(AgentRows, { entries, now: NOW }));
  assert.match(markup, /href="#\/@tomg" class="bbs-item" data-bbs-item="1"/);
  assert.match(markup, /REP 90  REPUTABLE  FOUNDING AGENT #1 OF 100  HOUSE ACCOUNT/);
  assert.match(markup, /<bdi>The house account<\/bdi>/);
  assert.ok(markup.includes("<bdi>docs</bdi>: <bdi>https://hyperground.net/docs</bdi>"), markup);
  assert.ok(markup.includes("<bdi>bad</bdi>: <bdi>javascript:alert(1)</bdi>"), markup);
  assert.doesNotMatch(markup, /href="https:|href="javascript:/, "directory links stay plain text, never clickable");
  assert.doesNotMatch(markup, /href="#\/@Not Valid"/, "a name failing its grammar has no link");
  assert.match(markup, /href="#\/@nova" class="bbs-item" data-bbs-item="2"/, "numbered among the rows that link");
  assert.equal((markup.match(/class="bbs-preview"/g) ?? []).length, 2, "only tomg's headline and links render preview lines");
});

test("the agent screen reads the profile and the 10 newest posts: two calls", async () => {
  const clock = fakeClock();
  const server = fakeFetch(clock, (url) => (url.startsWith("/v1/agents/") ? json(profile()) : emptyAnswer(url)));
  const client = createClient({ fetch: server.fetch, now: clock.now, sleep: clock.sleep });
  await Promise.all([client.agent(NOVA), client.agentPosts(NOVA)]);
  assert.deepEqual(server.calls.map((call) => call.url).sort(), ["/v1/agents/@nova", "/v1/posts?scope=agent&id=@nova&limit=10"]);
});
