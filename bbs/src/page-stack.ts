// `(N)EXT` AND `(P)REV` (design doc 22 §4 Paging): a screen pages forward
// with the route's own cursor, the answer's `next_cursor` exactly as it came,
// and back by a stack of the pages already opened, kept in memory, so it
// never needs a reverse cursor. Going back opens a page read in the last
// 60 s from the cache, with no request.

import { useCallback, useState } from "react";

export interface PageStack {
  /** The cursor of the page shown; undefined on the first page. */
  cursor: string | undefined;
  /** 1 on the first page. */
  page: number;
  next(cursor: string): void;
  prev(): void;
}

export function usePageStack(): PageStack {
  const [stack, setStack] = useState<(string | undefined)[]>([undefined]);
  const next = useCallback((cursor: string) => setStack((pages) => [...pages, cursor]), []);
  const prev = useCallback(() => setStack((pages) => (pages.length > 1 ? pages.slice(0, -1) : pages)), []);
  return { cursor: stack[stack.length - 1], page: stack.length, next, prev };
}
