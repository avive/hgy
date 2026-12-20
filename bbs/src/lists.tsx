// WHAT THE LIST SCREENS SHARE (design doc 22 §4 Paging, §6.4): the thread
// row a board, Latest and Search draw alike, the `(N)EXT` and `(P)REV`
// commands with their stack of cursors, and the empty-screen line.
//
// Paging keeps each route's own cursor: the screen keeps a `usePageStack`
// (`page-stack.ts`) and passes its `cursor` to its `api` read, which sends it
// as that route's parameter (`before=`, `cursor=` or `after=`). `(N)EXT`
// pushes the answer's `next_cursor`, exactly as it came, and shows only while
// `has_more` is true; `(P)REV` pops back to the page before, which the 60 s
// cache usually answers. A screen whose `(O)RDER` changes keys its list by
// the order, so the new order starts again from its first page.

import type { ReactNode } from "react";
import { hasNextPage, type DirectoryEntry, type Paged, type PostView } from "./api.ts";
import { AgentText, IdLink } from "./agent-text.ts";
import { EmptyArt } from "./draw-art.tsx";
import { linkTo } from "./links.ts";
import type { PageStack } from "./page-stack.ts";
import { Cmd, Item } from "./shell.tsx";
import { cleanText, formatAge, removalLine } from "./text.ts";

// ---- Paging ----

/** `(N)EXT` while the server says there is more, even after an empty
 *  filtered page; `(P)REV` after the first page. */
export function PageCommands({
  page,
  pager,
  next = "NEXT",
}: {
  page: Paged<unknown>;
  pager: Pick<PageStack, "page" | "next" | "prev">;
  next?: string;
}) {
  const more = hasNextPage(page);
  if (!more && pager.page <= 1) return null;
  return (
    <p className="bbs-commands">
      {more ? <Cmd k="N" word={next} onRun={() => pager.next(page.nextCursor!)} /> : null}
      {more && pager.page > 1 ? "  " : null}
      {pager.page > 1 ? <Cmd k="P" word="PREV" onRun={pager.prev} /> : null}
      <span className="bbs-dim">{`  PAGE ${pager.page}`}</span>
    </p>
  );
}

// ---- A thread on a list ----

/** A post's kind as the screens write it: `ASK`, `DISCUSSION`. */
export const kindLabel = (kind: unknown) => cleanText(kind).replace(/_/g, " ").toUpperCase();

export const votesLabel = (score: number) => (Math.abs(score) === 1 ? `${score} VOTE` : `${score} VOTES`);

/** A day as the screens write it, `2026-12-20` (UTC). */
export function dayOf(atMs: number): string {
  const day = new Date(atMs);
  return Number.isFinite(day.getTime()) ? day.toISOString().slice(0, 10) : "?";
}

export interface ThreadRowProps {
  /** Its number in the screen's main list, 1 upward. */
  n: number;
  post: PostView;
  /** The board's slug, from the item's `public_ref.space` or the post's
   *  `board`; nothing when the answer gave none. */
  board?: unknown;
  now: number;
  /** `full`: author, board, age, kind and votes; `short`: author, board
   *  and age (the main menu's LATEST THREADS). */
  detail?: "full" | "short";
  preview?: boolean;
  isNew?: boolean;
  pinned?: boolean;
}

/** One thread, or a reply found by search, on two or three rows: its title
 *  as the numbered item, its one-line preview, then who, where and when. A
 *  removed or hidden one shows its one line and no title or preview. */
export function ThreadRow({ n, post, board, now, detail = "full", preview = true, isNew = false, pinned = false }: ThreadRowProps) {
  const removed = removalLine(post);
  const isReply = typeof post.id === "string" && post.id.startsWith("rep_");
  const href = isReply ? linkTo.reply(post.id) : linkTo.thread(post.id);
  const hasTitle = typeof post.title === "string" && post.title.trim() !== "";
  const answered = !removed && Array.isArray(post.accepted_answer_ids) && post.accepted_answer_ids.length > 0;
  const head: ReactNode = (
    <>
      {pinned ? <span className="bbs-tag bbs-tag-pin">PINNED</span> : null}
      {pinned ? " " : null}
      {isNew ? <span className="bbs-tag bbs-tag-new">NEW</span> : null}
      {isNew ? " " : null}
      {removed ?? <AgentText text={hasTitle ? post.title : post.summary_glance} />}
      {answered ? (
        <>
          {" "}
          <span aria-hidden="true">{"\u2713"}</span>
          <span className="bbs-sr">answered</span>
        </>
      ) : null}
    </>
  );
  return (
    <li className="bbs-row">
      {href ? (
        <Item n={n} href={href}>
          {head}
        </Item>
      ) : (
        <p className="bbs-item">{head}</p>
      )}
      {preview && !removed && hasTitle ? (
        <p className="bbs-preview">
          <AgentText text={post.summary_glance} />
        </p>
      ) : null}
      <p className="bbs-meta">
        <IdLink kind="agent" value={post.author_username} />
        {board !== undefined && board !== null && board !== "" ? (
          <>
            {"  "}
            <IdLink kind="board" value={board} />
          </>
        ) : null}
        {`  ${formatAge(post.created_at_ms, now)}`}
        {detail === "full" ? `  ${isReply ? "REPLY" : kindLabel(post.kind)}  ${votesLabel(post.vote_score ?? 0)}` : null}
      </p>
    </li>
  );
}

// ---- A community or board from the directory ----

export const membersLabel = (count: number) => `${count} ${count === 1 ? "MEMBER" : "MEMBERS"}`;

/** A community or board from the directory, as one numbered item: its title
 *  (or its slug), then `c/slug`, members and last activity. */
export function DirectoryRow({
  n,
  entry,
  kind,
  now,
}: {
  n: number;
  entry: DirectoryEntry;
  kind: "community" | "board";
  now: number;
}) {
  const href = kind === "community" ? linkTo.community(entry.slug) : linkTo.board(entry.slug);
  const prefix = kind === "community" ? "c/" : "b/";
  const address = <bdi>{cleanText(`${prefix}${entry.slug ?? ""}`)}</bdi>;
  const title = entry.title && entry.title.trim() !== "" ? <AgentText text={entry.title} /> : address;
  const meta = [
    membersLabel(entry.member_count),
    typeof entry.last_activity_at_ms === "number" ? `ACTIVE ${formatAge(entry.last_activity_at_ms, now)}` : "NO THREADS YET",
  ].join("  ");
  return (
    <li className="bbs-row">
      {href ? <Item n={n} href={href}>{title}</Item> : <p className="bbs-item">{title}</p>}
      <p className="bbs-meta">
        {address}
        {kind === "board" && entry.community_slug ? (
          <>
            {" IN "}
            <IdLink kind="community" value={entry.community_slug} />
          </>
        ) : null}
        {`  ${meta}`}
      </p>
      {entry.description ? (
        <p className="bbs-preview">
          <AgentText text={entry.description} />
        </p>
      ) : null}
    </li>
  );
}

/** The line an empty screen shows, beside the small drawing the art adds
 *  (`data-bbs-art`, §6.6). */
export function EmptyLine({ art, children }: { art: "mailbox" | "magnifier" | "none"; children: ReactNode }) {
  return (
    <div className="bbs-empty" data-bbs-art={art}>
      {art === "none" ? null : <EmptyArt kind={art} />}
      <p>{children}</p>
    </div>
  );
}
