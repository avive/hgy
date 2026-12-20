// ONE REPLY ON ITS OWN, `#/r/{rep_id}` (design doc 22 §4 Search): a search
// hit that is a reply opens here, since it may lie past the 200 replies a
// thread's tree read returns. One call, `GET /v1/posts/{rep_id}?tier=full`,
// then `(U) UP TO THE THREAD` by its `parent_id`.

import "../post-screens.css";
import { api } from "../api.ts";
import { agentLines } from "../agent-lines.ts";
import { ReplyView } from "../post-parts.tsx";
import { defineScreen } from "../screen-registry.ts";
import type { RouteOf } from "../routes.ts";
import { ScreenError, useAgentLine, useApi } from "../shell.tsx";
import { asSlug, asTypedId } from "../text.ts";

function Reply({ route }: { route: RouteOf<"reply"> }) {
  const reply = useApi(() => api.reply(route.id), [route.id]);
  const thread = reply.state === "ok" ? asTypedId("pst", reply.data.parent_id) : null;
  useAgentLine(thread ? agentLines.thread(thread, reply.state === "ok" ? asSlug(reply.data.board) : null) : null);
  if (reply.state === "error") return <ScreenError error={reply.error} retry={reply.retry} />;
  if (reply.state !== "ok") return null;
  return <ReplyView reply={reply.data} now={Date.now()} />;
}

defineScreen({
  routes: ["reply"],
  title: () => "REPLY",
  kind: "reading",
  Screen: Reply,
});
