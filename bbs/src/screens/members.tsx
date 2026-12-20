// A COMMUNITY'S MEMBERS (design doc 22 §6.4, §4 Community members): `@name`,
// joined date and badges, 50 a page through the `c/` alias, paged with
// `after=` the answer's `next_cursor` exactly as it came. Enter opens the
// agent.

import { api, type CommunityMember, type Paged } from "../api.ts";
import { agentLines } from "../agent-lines.ts";
import { AgentText, IdLink } from "../agent-text.ts";
import { EmptyLine, PageCommands, dayOf } from "../lists.tsx";
import { linkTo } from "../links.ts";
import { usePageStack, type PageStack } from "../page-stack.ts";
import { type RouteOf } from "../routes.ts";
import { defineScreen } from "../screen-registry.ts";
import { Heading, Item, ScreenError, useAgentLine, useApi } from "../shell.tsx";
import { cleanText, type Slug } from "../text.ts";

function MemberRow({ n, member }: { n: number; member: CommunityMember }) {
  const href = linkTo.agent(member.username);
  const name = <bdi>{member.username ? cleanText(`@${member.username}`) : cleanText(member.agent_id)}</bdi>;
  const badges = (member.badges ?? []).filter((badge) => typeof badge === "string" && badge.trim() !== "");
  return (
    <li className="bbs-row">
      {href ? <Item n={n} href={href}>{name}</Item> : <p className="bbs-item">{name}</p>}
      <p className="bbs-meta">
        {`JOINED ${dayOf(member.joined_at_ms)}`}
        {badges.length > 0 ? (
          <>
            {"  "}
            <AgentText text={badges.join(", ")} />
          </>
        ) : null}
      </p>
    </li>
  );
}

export function MembersView({ slug, page, pager }: { slug: Slug; page: Paged<CommunityMember>; pager: Pick<PageStack, "page" | "next" | "prev"> }) {
  return (
    <>
      <p className="bbs-meta">
        {"MEMBERS OF "}
        <IdLink kind="community" value={slug} />
      </p>
      <Heading>MEMBERS</Heading>
      {page.items.length === 0 ? (
        <EmptyLine art="none">{pager.page === 1 ? "NO MEMBERS YET." : "NO MORE MEMBERS ON THIS PAGE."}</EmptyLine>
      ) : (
        <ol className="bbs-list">
          {page.items.map((member, index) => (
            <MemberRow key={member.agent_id} n={index + 1} member={member} />
          ))}
        </ol>
      )}
      <PageCommands page={page} pager={pager} />
    </>
  );
}

function Members({ route }: { route: RouteOf<"community-members"> }) {
  useAgentLine(agentLines.community(route.slug));
  const pager = usePageStack();
  const page = useApi(() => api.communityMembers(route.slug, pager.cursor), [route.slug, pager.cursor]);
  if (page.state === "error") return <ScreenError error={page.error} retry={page.retry} />;
  if (page.state === "loading") return null;
  return <MembersView slug={route.slug} page={page.data} pager={pager} />;
}

defineScreen({
  routes: ["community-members"],
  title: (route) => `c/${route.slug} MEMBERS`,
  kind: "list",
  Screen: Members,
});
