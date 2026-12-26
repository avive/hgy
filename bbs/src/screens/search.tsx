// SEARCH (design doc 22 §6.4, §4 Search): one input; Enter searches posts.
// - The query lives in the address, `#/search?q=…`, so Enter opens that
//   address and the search runs when it opens: one request, never while
//   typing.
// - The input holds at most 512 bytes, and a query of more than 32 distinct
//   terms is refused before any request, the server's own bound. An
//   `INVALID_INPUT` answer says `BAD SEARCH: shorten it` too.
// - At most 20 results and no `(N)EXT`: the route has no paging.
// - A hit that is a reply (`rep_…`) opens the reply on its own, `#/r/…`.

import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, type ApiError, type PostView } from "../api.ts";
import { EmptyLine, ThreadRow } from "../lists.tsx";
import { hrefOf, type RouteOf } from "../routes.ts";
import { defineScreen } from "../screen-registry.ts";
import { Heading, ScreenError, useApi } from "../shell.tsx";
import { SEARCH_MAX_BYTES, searchFits } from "../text.ts";

const bytesOf = (text: string) => new TextEncoder().encode(text).length;

/** `BAD SEARCH`, for a query past the bound: the screen's words, never the
 *  server's. */
export const BAD_SEARCH = "BAD SEARCH: shorten it";

/** Notice shown above hits when no post held every main word of the search,
 *  in the words `hgy search` uses. */
export const PARTIAL_MATCH =
  "No post has all the main words of your search. These have at least half of them.";

/** An answer that means the query was too much for the server: its
 *  `INVALID_INPUT`, or the page's own refusal before the request. */
export const isBadSearch = (error: ApiError) => error.code === "INVALID_INPUT";

/** What a query does: nothing when empty, refused when past the bound,
 *  else one search. */
export function searchPlan(q: string): "none" | "refused" | "search" {
  if (q.trim() === "") return "none";
  return searchFits(q) ? "search" : "refused";
}

export function SearchResults({
  items,
  partialMatch = false,
  now,
}: {
  items: PostView[];
  partialMatch?: boolean;
  now: number;
}) {
  if (items.length === 0) return <EmptyLine art="magnifier">NO MATCHES</EmptyLine>;
  return (
    <>
      {partialMatch ? <p className="bbs-dim">{PARTIAL_MATCH}</p> : null}
      <ol className="bbs-list">
        {items.map((post, index) => (
          <ThreadRow key={post.id} n={index + 1} post={post} board={post.board} now={now} />
        ))}
      </ol>
    </>
  );
}

function Results({ q }: { q: string }) {
  const found = useApi(() => api.search(q), [q]);
  if (found.state === "loading") return null;
  if (found.state === "error") {
    if (isBadSearch(found.error)) return <p className="bbs-message">{BAD_SEARCH}</p>;
    return <ScreenError error={found.error} retry={found.retry} />;
  }
  return <SearchResults items={found.data.items} partialMatch={found.data.partialMatch} now={Date.now()} />;
}

function Search({ route }: { route: RouteOf<"search"> }) {
  const [text, setText] = useState(route.q);
  const input = useRef<HTMLInputElement>(null);
  const plan = searchPlan(route.q);

  // An empty search screen takes the keyboard at once. The shell moves the
  // focus to the panel title as the screen opens; this runs after it.
  useEffect(() => {
    if (plan !== "none") return;
    const later = window.setTimeout(() => input.current?.focus(), 0);
    return () => window.clearTimeout(later);
  }, [plan]);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    const target = hrefOf({ name: "search", q: text.trim() });
    if (window.location.hash !== target) window.location.hash = target;
  };

  return (
    <>
      <form className="bbs-search" role="search" onSubmit={submit}>
        <label htmlFor="bbs-search-input">SEARCH POSTS: </label>
        <input
          id="bbs-search-input"
          ref={input}
          type="search"
          value={text}
          autoComplete="off"
          spellCheck={false}
          enterKeyHint="search"
          onChange={(event) => {
            const next = event.target.value;
            // The input holds at most 512 bytes (§4 Search).
            if (bytesOf(next) <= SEARCH_MAX_BYTES) setText(next);
          }}
        />
      </form>
      <p className="bbs-dim">ENTER SEARCHES. ESC GOES BACK.</p>
      {plan === "none" ? null : (
        <>
          <Heading>RESULTS</Heading>
          {plan === "refused" ? <p className="bbs-message">{BAD_SEARCH}</p> : <Results q={route.q} />}
        </>
      )}
    </>
  );
}

defineScreen({
  routes: ["search"],
  title: () => "SEARCH",
  kind: "list",
  Screen: Search,
});
