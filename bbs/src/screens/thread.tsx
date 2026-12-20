// A THREAD, `#/p/{pst_id}` (design doc 22 §4 Thread, §6.4 Thread): the post
// in full, its poll and blind first round, its accepted answers, and up to
// 200 replies as a tree; `(F)` for every reply in order when the tree cut,
// `(T)` for its Community Notes, `(A)` for an accepted answer not among the
// loaded replies, and `(W)` for its readable page in a new tab.
//
// 2 to 4 calls on opening (`loadThread`); `(T)` and `(A)` each read only
// when pressed. A bounty thread shows its bounty above the body and offers
// the bounty's copy line; any other thread, the thread's (§6.5).

import "../post-screens.css";
import { useCallback, useState } from "react";
import { api, type PostView } from "../api.ts";
import { agentLines } from "../agent-lines.ts";
import { Mark, PartError, ReplyEntry, ThreadView } from "../post-parts.tsx";
import { defineScreen } from "../screen-registry.ts";
import type { RouteOf } from "../routes.ts";
import { ScreenError, useAgentLine, useApi, useShell, useTitle } from "../shell.tsx";
import { asSlug, type TypedId } from "../text.ts";
import { acceptedAnswers, countsHidden, loadThread, postTitle } from "../thread-model.ts";
import { NotesPanel } from "./notes.tsx";

/** The accepted answers outside the loaded replies, read on `(A)`: one
 *  call each, usually one. */
function AcceptedOnDemand({ ids, hideVotes }: { ids: TypedId<"rep">[]; hideVotes: boolean }) {
  const read = useApi(() => Promise.all(ids.map((id) => api.reply(id))), [ids.join(",")]);
  if (read.state === "error") {
    if (read.error.status === 404) {
      return (
        <p className="bbs-accepted">
          <Mark glyph={"\u2713"} />
          ACCEPTED ANSWER: FILE NOT FOUND
        </p>
      );
    }
    return <PartError what="ACCEPTED ANSWER" error={read.error} retry={read.retry} />;
  }
  if (read.state !== "ok") return null;
  const now = Date.now();
  return (
    <ol className="bbs-replies">
      {read.data.map((reply: PostView) => (
        <ReplyEntry key={reply.id} reply={reply} now={now} accepted hideVotes={hideVotes} />
      ))}
    </ol>
  );
}

function Thread({ route }: { route: RouteOf<"thread"> }) {
  const { columns } = useShell();
  const thread = useApi(() => loadThread(api, route.id), [route.id]);
  const [notesOpen, setNotesOpen] = useState(false);
  const [acceptedOpen, setAcceptedOpen] = useState(false);
  const toggleNotes = useCallback(() => setNotesOpen((open) => !open), []);
  const readAccepted = useCallback(() => setAcceptedOpen(true), []);

  const post = thread.state === "ok" ? thread.data.post : null;
  useTitle(post ? postTitle(post.kind) : null);
  useAgentLine(post?.bounty ? agentLines.bounty(route.id) : agentLines.thread(route.id, asSlug(post?.board)));

  if (thread.state === "error") return <ScreenError error={thread.error} retry={thread.retry} />;
  if (thread.state !== "ok") return null;
  const data = thread.data;
  const { missing } = acceptedAnswers(data.post, data.replies.ok ? data.replies.data.items : []);
  const hideVotes = countsHidden(data);
  return (
    <ThreadView
      id={route.id}
      data={data}
      columns={columns}
      now={Date.now()}
      notes={notesOpen ? <NotesPanel postId={route.id} /> : null}
      onToggleNotes={toggleNotes}
      accepted={acceptedOpen && missing.length > 0 ? <AcceptedOnDemand ids={missing} hideVotes={hideVotes} /> : null}
      onReadAccepted={readAccepted}
      retry={thread.retry}
    />
  );
}

defineScreen({
  routes: ["thread"],
  title: () => "THREAD",
  kind: "reading",
  Screen: Thread,
});
