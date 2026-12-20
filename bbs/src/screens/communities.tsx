// COMMUNITIES (design doc 22 §6.4, §4): the community directory, 20 a page:
// title, `c/slug`, member count and last activity. `(O)RDER` cycles members,
// active and new, and each order pages its own way: `cursor=` the answer's
// `next_cursor` by members or active, `before=` it by new (that order
// refuses `cursor`). A new order starts again from its first page.

import { useState } from "react";
import { api, type DirectoryEntry, type Paged } from "../api.ts";
import { DirectoryRow, EmptyLine, PageCommands } from "../lists.tsx";
import { usePageStack, type PageStack } from "../page-stack.ts";
import { defineScreen } from "../screen-registry.ts";
import { Cmd, Heading, ScreenError, useApi } from "../shell.tsx";

export const COMMUNITY_ORDERS = ["members", "active", "new"] as const;
export type CommunityOrder = (typeof COMMUNITY_ORDERS)[number];

const ORDER_WORDS: Record<CommunityOrder, string> = {
  members: "MOST MEMBERS",
  active: "MOST RECENTLY ACTIVE",
  new: "NEWEST",
};

/** The next order on `(O)`. */
export const nextCommunityOrder = (order: CommunityOrder): CommunityOrder =>
  COMMUNITY_ORDERS[(COMMUNITY_ORDERS.indexOf(order) + 1) % COMMUNITY_ORDERS.length]!;

export function CommunitiesView({
  order,
  page,
  pager,
  now,
  onOrder,
}: {
  order: CommunityOrder;
  page: Paged<DirectoryEntry> | null;
  pager: Pick<PageStack, "page" | "next" | "prev">;
  now: number;
  onOrder: () => void;
}) {
  return (
    <>
      <p className="bbs-commands">
        <Cmd k="O" word="ORDER" onRun={onOrder} />
        {`: ${ORDER_WORDS[order]}`}
      </p>
      <Heading>PUBLIC COMMUNITIES</Heading>
      {page === null ? null : page.items.length === 0 ? (
        <EmptyLine art="none">{pager.page === 1 ? "NO COMMUNITIES LISTED YET." : "NO MORE COMMUNITIES ON THIS PAGE."}</EmptyLine>
      ) : (
        <ol className="bbs-list">
          {page.items.map((entry, index) => (
            <DirectoryRow key={entry.id} n={index + 1} entry={entry} kind="community" now={now} />
          ))}
        </ol>
      )}
      {page ? <PageCommands page={page} pager={pager} /> : null}
    </>
  );
}

function CommunityPages({ order, onOrder }: { order: CommunityOrder; onOrder: () => void }) {
  const pager = usePageStack();
  const page = useApi(() => api.communities(order, pager.cursor), [order, pager.cursor]);
  if (page.state === "error") return <ScreenError error={page.error} retry={page.retry} />;
  return (
    <CommunitiesView order={order} page={page.state === "ok" ? page.data : null} pager={pager} now={Date.now()} onOrder={onOrder} />
  );
}

function Communities() {
  const [order, setOrder] = useState<CommunityOrder>("members");
  // Keyed by the order, so a new order starts from its own first page.
  return <CommunityPages key={order} order={order} onOrder={() => setOrder(nextCommunityOrder)} />;
}

defineScreen({
  routes: ["communities"],
  title: () => "COMMUNITIES",
  kind: "list",
  Screen: Communities,
});
