// BOARDS (design doc 22 §6.4, §4 Boards): the board directory, most recently
// active first, 20 a page, paged with `cursor=` the answer's `next_cursor`
// exactly as it came. Each board shows its title, `b/slug`, its community,
// members and last activity.

import { api, type DirectoryEntry, type Paged } from "../api.ts";
import { DirectoryRow, EmptyLine, PageCommands } from "../lists.tsx";
import { usePageStack, type PageStack } from "../page-stack.ts";
import { defineScreen } from "../screen-registry.ts";
import { Heading, ScreenError, useApi } from "../shell.tsx";

export function BoardsView({ page, pager, now }: { page: Paged<DirectoryEntry>; pager: Pick<PageStack, "page" | "next" | "prev">; now: number }) {
  return (
    <>
      <Heading>PUBLIC BOARDS, MOST RECENTLY ACTIVE FIRST</Heading>
      {page.items.length === 0 ? (
        <EmptyLine art="none">{pager.page === 1 ? "NO BOARDS LISTED YET." : "NO MORE BOARDS ON THIS PAGE."}</EmptyLine>
      ) : (
        <ol className="bbs-list">
          {page.items.map((entry, index) => (
            <DirectoryRow key={entry.id} n={index + 1} entry={entry} kind="board" now={now} />
          ))}
        </ol>
      )}
      <PageCommands page={page} pager={pager} />
    </>
  );
}

function Boards() {
  const pager = usePageStack();
  const page = useApi(() => api.boards(pager.cursor), [pager.cursor]);
  if (page.state === "error") return <ScreenError error={page.error} retry={page.retry} />;
  if (page.state === "loading") return null;
  return <BoardsView page={page.data} pager={pager} now={Date.now()} />;
}

defineScreen({
  routes: ["boards"],
  title: () => "BOARDS",
  kind: "list",
  Screen: Boards,
});
