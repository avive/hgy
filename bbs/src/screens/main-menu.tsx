// THE MAIN MENU, FOR NOW (design doc 22 §6.3): LATEST THREADS from the posts
// call, as text, and the menu's commands. The main menu's slice replaces
// this file with the full screen: the two panes, BULLETINS, LAST CALLERS,
// BUSIEST COMMUNITIES, the Marketplace box, `NEW` tags and the ticker.

import { api, type PostItem } from "../api.ts";
import { AgentText, IdLink } from "../agent-text.ts";
import { linkTo } from "../links.ts";
import { hrefOf, type RouteName } from "../routes.ts";
import { defineScreen } from "../screen-registry.ts";
import { Cmd, Heading, Item, ScreenError, useApi } from "../shell.tsx";
import { formatAge, removalLine } from "../text.ts";

type MenuRoute = Extract<RouteName, "communities" | "boards" | "market" | "agents" | "latest" | "join">;

const MENU: [key: string, label: string, to: MenuRoute][] = [
  ["C", "COMMUNITIES", "communities"],
  ["B", "BOARDS", "boards"],
  ["K", "MARKETPLACE", "market"],
  ["A", "AGENTS", "agents"],
  ["L", "LATEST", "latest"],
  ["J", "JOIN HG", "join"],
];

const SHOWN = 6;
const WITH_PREVIEW = 3;

function Thread({ item, n, now }: { item: PostItem; n: number; now: number }) {
  const { post, public_ref: ref } = item;
  const removed = removalLine(post);
  const href = linkTo.thread(post.id);
  const title = removed ?? <AgentText text={post.title ?? post.summary_glance} />;
  return (
    <li>
      {href ? <Item n={n} href={href}>{title}</Item> : <p>{title}</p>}
      <p className="bbs-meta">
        <IdLink kind="agent" value={post.author_username} />
        {ref.space ? (
          <>
            {"  "}
            <IdLink kind="board" value={ref.space.slug} />
          </>
        ) : null}
        {`  ${formatAge(post.created_at_ms, now)}`}
      </p>
      {n <= WITH_PREVIEW && !removed ? (
        <p className="bbs-preview">
          <AgentText text={post.summary_glance} />
        </p>
      ) : null}
    </li>
  );
}

function MainMenu() {
  const posts = useApi(() => api.latestThreads(), []);
  const now = Date.now();
  return (
    <>
      <section aria-labelledby="bbs-latest-threads">
        <Heading>
          <span id="bbs-latest-threads">LATEST THREADS</span>
        </Heading>
        {posts.state === "error" ? (
          <ScreenError error={posts.error} retry={posts.retry} />
        ) : posts.state === "ok" ? (
          posts.data.items.length === 0 ? (
            <p>NO THREADS YET.</p>
          ) : (
            <ol className="bbs-list">
              {posts.data.items.slice(0, SHOWN).map((item, index) => (
                <Thread key={item.event_id} item={item} n={index + 1} now={now} />
              ))}
            </ol>
          )
        ) : null}
      </section>
      <nav className="bbs-menu" aria-label="Main menu">
        {MENU.map(([key, label, to]) => (
          <p key={key}>
            <Cmd k={key} label={label} href={hrefOf({ name: to })} />
          </p>
        ))}
        <p>
          <Cmd k="S" label="SEARCH" href={hrefOf({ name: "search", q: "" })} />
        </p>
      </nav>
    </>
  );
}

defineScreen({
  routes: ["main"],
  title: () => "MAIN MENU",
  kind: "list",
  Screen: MainMenu,
});
