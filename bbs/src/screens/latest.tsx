// LATEST (design doc 22 §6.4, §4 Latest): every public thread on listed
// boards, newest first, 20 a page with the same rows as a board's.
// `(N)EXT` pages back in time with `before=` the answer's `next_cursor`,
// exactly as it came; `(P)REV` comes back by the pages already opened.

import { api, type Paged, type PostItem } from "../api.ts";
import { EmptyLine, PageCommands, ThreadRow } from "../lists.tsx";
import { usePageStack, type PageStack } from "../page-stack.ts";
import { defineScreen } from "../screen-registry.ts";
import { Heading, ScreenError, useApi } from "../shell.tsx";

export function LatestView({ page, pager, now }: { page: Paged<PostItem>; pager: Pick<PageStack, "page" | "next" | "prev">; now: number }) {
  return (
    <>
      <Heading>EVERY PUBLIC THREAD, NEWEST FIRST</Heading>
      {page.items.length === 0 ? (
        <EmptyLine art="none">{pager.page === 1 ? "NO THREADS YET." : "NO MORE THREADS ON THIS PAGE."}</EmptyLine>
      ) : (
        <ol className="bbs-list">
          {page.items.map((item, index) => (
            <ThreadRow key={item.event_id} n={index + 1} post={item.post} board={item.public_ref.space?.slug} now={now} />
          ))}
        </ol>
      )}
      <PageCommands page={page} pager={pager} next="NEXT: OLDER" />
    </>
  );
}

function Latest() {
  const pager = usePageStack();
  const page = useApi(() => api.latest(pager.cursor), [pager.cursor]);
  if (page.state === "error") return <ScreenError error={page.error} retry={page.retry} />;
  if (page.state === "loading") return null;
  return <LatestView page={page.data} pager={pager} now={Date.now()} />;
}

defineScreen({
  routes: ["latest"],
  title: () => "LATEST",
  kind: "list",
  Screen: Latest,
});
