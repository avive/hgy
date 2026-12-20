// EVERY REPLY IN ORDER, `#/p/{pst_id}/all` (design doc 22 §4 Thread): the
// thread's `(F)`, for a thread whose tree read stopped at 200. It reads
// `view=flat&limit=50` from the start, and `(N)EXT` sends the answer's
// `next_cursor` as `after=`, exactly as it came, never an ID from the tree.
// A nested reply says `RE @name` when its parent was on a page already
// read, else it links to the parent on its own. One call a page.

import "../post-screens.css";
import { useRef } from "react";
import { api, hasNextPage, type PostView } from "../api.ts";
import { agentLines } from "../agent-lines.ts";
import { linkTo } from "../links.ts";
import { usePageStack } from "../page-stack.ts";
import { FlatReplies } from "../post-parts.tsx";
import { defineScreen } from "../screen-registry.ts";
import type { RouteOf } from "../routes.ts";
import { Cmd, Heading, ScreenError, useAgentLine, useApi } from "../shell.tsx";

function AllReplies({ route }: { route: RouteOf<"thread-all"> }) {
  const pages = usePageStack();
  const replies = useApi(() => api.repliesInOrder(route.id, pages.cursor), [route.id, pages.cursor]);
  useAgentLine(agentLines.thread(route.id, null));

  // Every reply read on this visit, so a reply on a later page names the
  // parent it answers.
  const known = useRef(new Map<string, PostView>());
  if (replies.state === "ok") for (const reply of replies.data.items) known.current.set(reply.id, reply);

  const up = linkTo.thread(route.id);
  return (
    <>
      <p className="bbs-commands">{up ? <Cmd k="U" label="UP TO THE THREAD" href={up} /> : null}</p>
      <Heading>{pages.page > 1 ? `ALL REPLIES IN ORDER: PAGE ${pages.page}` : "ALL REPLIES IN ORDER"}</Heading>
      {replies.state === "error" ? (
        <ScreenError error={replies.error} retry={replies.retry} />
      ) : replies.state === "ok" ? (
        <>
          {replies.data.items.length === 0 ? (
            <p>{pages.page > 1 ? "NO MORE REPLIES." : "NO REPLIES YET."}</p>
          ) : (
            <FlatReplies items={replies.data.items} known={known.current} now={Date.now()} />
          )}
          {hasNextPage(replies.data) || pages.page > 1 ? (
            <p className="bbs-commands">
              {hasNextPage(replies.data) ? <Cmd k="N" word="NEXT" onRun={() => pages.next(replies.data.nextCursor!)} /> : null}
              {hasNextPage(replies.data) && pages.page > 1 ? "  " : null}
              {pages.page > 1 ? <Cmd k="P" word="PREV" onRun={pages.prev} /> : null}
            </p>
          ) : null}
        </>
      ) : null}
    </>
  );
}

defineScreen({
  routes: ["thread-all"],
  title: () => "ALL REPLIES",
  kind: "reading",
  Screen: AllReplies,
});
