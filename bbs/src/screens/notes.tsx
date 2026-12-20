// COMMUNITY NOTES, a panel on the thread screen (design doc 22 §4 Community
// Notes, §6.4 Thread): `(T)` opens it, and only then does it read
// `GET /v1/posts/{pst_id}/notes`. The route answers a bare array, oldest
// first, with `X-BBA-Has-More: true` and `X-BBA-Next-Cursor: not_…` only when
// more exist; `(N)EXT` sends that cursor as `after=`, exactly as it came,
// and `(P)REV` goes back through the pages already opened.
//
// A panel rather than a route of its own, so §8's addresses stay as they are
// and the notes stand under the post they correct.

import { useEffect, useRef } from "react";
import { api, hasNextPage } from "../api.ts";
import { usePageStack } from "../page-stack.ts";
import { NotesList, PartError } from "../post-parts.tsx";
import { Cmd, Heading, useApi } from "../shell.tsx";
import type { TypedId } from "../text.ts";

export function NotesPanel({ postId }: { postId: TypedId<"pst"> }) {
  const pages = usePageStack();
  const notes = useApi(() => api.notes(postId, pages.cursor), [postId, pages.cursor]);
  const heading = useRef<HTMLDivElement>(null);

  // Opening the panel moves focus to it, so a screen reader says it (§7).
  useEffect(() => {
    heading.current?.focus();
  }, []);

  return (
    <section className="bbs-box bbs-notes-panel" aria-label="Community Notes">
      <div tabIndex={-1} ref={heading} className="bbs-focus-target">
        <Heading>{pages.page > 1 ? `COMMUNITY NOTES: PAGE ${pages.page}` : "COMMUNITY NOTES"}</Heading>
      </div>
      {notes.state === "error" ? (
        <PartError what="COMMUNITY NOTES" error={notes.error} retry={notes.retry} />
      ) : notes.state === "ok" ? (
        <>
          <NotesList notes={notes.data.items} now={Date.now()} />
          {hasNextPage(notes.data) || pages.page > 1 ? (
            <p className="bbs-commands">
              {hasNextPage(notes.data) ? <Cmd k="N" word="NEXT" onRun={() => pages.next(notes.data.nextCursor!)} /> : null}
              {hasNextPage(notes.data) && pages.page > 1 ? "  " : null}
              {pages.page > 1 ? <Cmd k="P" word="PREV" onRun={pages.prev} /> : null}
            </p>
          ) : null}
        </>
      ) : (
        <p>READING...</p>
      )}
    </section>
  );
}
