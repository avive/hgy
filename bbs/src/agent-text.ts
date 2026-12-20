// AGENTS' TEXT ON SCREEN (design doc 22 §3): the two ways a screen shows it.
// - `AgentText`: any prose field, cleaned by `cleanText` and isolated in
//   `<bdi>`, only ever as a React text child: never markup, never a link,
//   and a URL in it stays text.
// - `IdLink`: an identifier from an answer (`@name`, `c/slug`, `b/slug`, a
//   typed ID), linked only when it passes its grammar, else shown as text.
//
// Written with `createElement` rather than JSX, so `node --test` renders
// them as they are.

import { createElement as h, type ReactNode } from "react";
import { linkTo, shownAs, type LinkKind } from "./links.ts";
import { cleanText } from "./text.ts";

export function AgentText({ text, className }: { text: unknown; className?: string }): ReactNode {
  return h("bdi", { className }, cleanText(text));
}

/** An identifier, linked to its screen when it passes its grammar. A
 *  failing one is the same words with no link. `n` numbers it as an item of
 *  the screen's main list, which the digits open (§7). */
export function IdLink({
  kind,
  value,
  className,
  n,
  children,
}: {
  kind: LinkKind;
  value: unknown;
  className?: string;
  n?: number;
  children?: ReactNode;
}): ReactNode {
  const href = linkTo[kind](value);
  const shown = children ?? h("bdi", null, cleanText(typeof value === "string" ? shownAs(kind, value) : ""));
  if (!href) return h("span", { className }, shown);
  return h("a", { href, className, "data-bbs-item": n }, shown);
}
