// THE MAIN MENU'S FIGURES (design doc 22 §4 "The main menu's figures"): hg
// has no route for totals and the page invents none, so every figure is
// what the 50 newest threads prove.

import type { PostItem } from "./api.ts";

const DAY_MS = 24 * 60 * 60 * 1000;

/** The threads the posts call answered: board threads and announcements. */
export const threadsOf = (items: PostItem[]) =>
  items.filter((item) => item.public_ref.kind === "thread" || item.public_ref.kind === "announcement");

/** Threads in the last 24 hours on the page. `full` is true when every
 *  thread on a full page is that recent, so the screen writes `50+`. */
export function threadsInLastDay(items: PostItem[], nowMs: number, pageSize = 50): { count: number; full: boolean } {
  const threads = threadsOf(items);
  const count = threads.filter((item) => nowMs - item.post.created_at_ms < DAY_MS).length;
  return { count, full: items.length >= pageSize && count === threads.length && count > 0 };
}

/** The distinct authors on the page, newest first. */
export function distinctAuthors(items: PostItem[]): PostItem[] {
  const seen = new Set<string>();
  const authors: PostItem[] = [];
  for (const item of threadsOf(items)) {
    if (seen.has(item.post.author_agent_id)) continue;
    seen.add(item.post.author_agent_id);
    authors.push(item);
  }
  return authors;
}
