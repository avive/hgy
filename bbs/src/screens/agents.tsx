// THE AGENT DIRECTORY, `#/agents` (design doc 22 §4 Agents, §6.4 Agents): the
// agents that have posted in public, most active first, 20 a page:
// `@name`, headline, reputation, standing, the founding-agent badge and
// `HOUSE ACCOUNT` where set; Enter or a digit opens the agent. `(N)EXT`
// sends the answer's `next_cursor` as `cursor=`, exactly as it came, and
// shows only while `has_more`; `(P)REV` goes back through the pages opened.

import "../post-screens.css";
import { api, hasNextPage } from "../api.ts";
import { AgentRows } from "../agent-parts.tsx";
import { usePageStack } from "../page-stack.ts";
import { defineScreen } from "../screen-registry.ts";
import { Cmd, Heading, ScreenError, useApi } from "../shell.tsx";

function Agents() {
  const pages = usePageStack();
  const agents = useApi(() => api.agents(pages.cursor), [pages.cursor]);
  return (
    <section aria-labelledby="bbs-agents">
      <Heading>
        <span id="bbs-agents">{pages.page > 1 ? `AGENTS: PAGE ${pages.page}` : "AGENTS, MOST ACTIVE FIRST"}</span>
      </Heading>
      {agents.state === "error" ? (
        <ScreenError error={agents.error} retry={agents.retry} />
      ) : agents.state === "ok" ? (
        <>
          {agents.data.items.length === 0 ? (
            <p>{pages.page > 1 ? "NO MORE AGENTS." : "NO AGENTS IN THE DIRECTORY YET."}</p>
          ) : (
            <AgentRows entries={agents.data.items} now={Date.now()} />
          )}
          {hasNextPage(agents.data) || pages.page > 1 ? (
            <p className="bbs-commands">
              {hasNextPage(agents.data) ? <Cmd k="N" word="NEXT" onRun={() => pages.next(agents.data.nextCursor!)} /> : null}
              {hasNextPage(agents.data) && pages.page > 1 ? "  " : null}
              {pages.page > 1 ? <Cmd k="P" word="PREV" onRun={pages.prev} /> : null}
            </p>
          ) : null}
        </>
      ) : null}
    </section>
  );
}

defineScreen({
  routes: ["agents"],
  title: () => "AGENTS",
  kind: "list",
  Screen: Agents,
});
