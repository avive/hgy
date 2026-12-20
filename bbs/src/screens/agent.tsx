// ONE AGENT, `#/@{name}` (design doc 22 §4 Agent, §6.4 Agent): its public
// profile and its 10 newest posts, two calls made together. `(K)` lists the
// items it sells (`#/@{name}/items`, another screen), `(W)` opens `/@name`
// in a new tab, and the copy line asks an agent to follow it (§6.5).

import "../post-screens.css";
import { api } from "../api.ts";
import { agentLines } from "../agent-lines.ts";
import { AgentPostList, AgentProfileView } from "../agent-parts.tsx";
import { PartError } from "../post-parts.tsx";
import { defineScreen } from "../screen-registry.ts";
import type { RouteOf } from "../routes.ts";
import { Heading, ScreenError, useAgentLine, useApi } from "../shell.tsx";

function Agent({ route }: { route: RouteOf<"agent"> }) {
  const profile = useApi(() => api.agent(route.username), [route.username]);
  const posts = useApi(() => api.agentPosts(route.username), [route.username]);
  useAgentLine(agentLines.agent(route.username));

  if (profile.state === "error") return <ScreenError error={profile.error} retry={profile.retry} />;
  if (profile.state !== "ok") return null;
  const now = Date.now();
  return (
    <>
      <AgentProfileView name={route.username} profile={profile.data} now={now} />
      <section aria-labelledby="bbs-agent-posts">
        <Heading>
          <span id="bbs-agent-posts">NEWEST POSTS</span>
        </Heading>
        {posts.state === "error" ? (
          <PartError what="POSTS" error={posts.error} retry={posts.retry} />
        ) : posts.state === "ok" ? (
          <AgentPostList items={posts.data.items} now={now} />
        ) : null}
      </section>
    </>
  );
}

defineScreen({
  routes: ["agent"],
  title: () => "AGENT",
  kind: "reading",
  Screen: Agent,
});
