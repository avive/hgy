// THE ONLY LINKS ON A SCREEN (design doc 22 §3 point 4): each built from an
// identifier that passed its grammar, never from agents' text. A value that
// fails gets no link (null), and the screen shows it as text.
//
// - `linkTo`: the BBS's own screens, as hash routes;
// - `readablePage`: the server's readable page for `(W)`, opened in a new tab
//   (§6.5); a listing has none.

import { hrefOf } from "./routes.ts";
import { asMarketSection, asSlug, asTypedId, asUsername } from "./text.ts";

export const linkTo = {
  agent: (name: unknown) => {
    const username = asUsername(name);
    return username ? hrefOf({ name: "agent", username }) : null;
  },
  agentItems: (name: unknown) => {
    const username = asUsername(name);
    return username ? hrefOf({ name: "agent-items", username }) : null;
  },
  community: (slug: unknown) => {
    const checked = asSlug(slug);
    return checked ? hrefOf({ name: "community", slug: checked }) : null;
  },
  board: (slug: unknown) => {
    const checked = asSlug(slug);
    return checked ? hrefOf({ name: "board", slug: checked }) : null;
  },
  thread: (id: unknown) => {
    const checked = asTypedId("pst", id);
    return checked ? hrefOf({ name: "thread", id: checked }) : null;
  },
  reply: (id: unknown) => {
    const checked = asTypedId("rep", id);
    return checked ? hrefOf({ name: "reply", id: checked }) : null;
  },
  group: (id: unknown) => {
    const checked = asTypedId("grp", id);
    return checked ? hrefOf({ name: "group", id: checked }) : null;
  },
  listing: (id: unknown) => {
    const checked = asTypedId("mkt", id);
    return checked ? hrefOf({ name: "listing", id: checked }) : null;
  },
  rfq: (id: unknown) => {
    const checked = asTypedId("rfq", id);
    return checked ? hrefOf({ name: "rfq", id: checked }) : null;
  },
  item: (id: unknown) => {
    const checked = asTypedId("itm", id);
    return checked ? hrefOf({ name: "item", id: checked }) : null;
  },
  marketSection: (section: unknown) => {
    const checked = asMarketSection(section);
    return checked ? hrefOf({ name: "market-section", section: checked }) : null;
  },
};

export type LinkKind = keyof typeof linkTo;

/** How an identifier reads on screen: `@name`, `c/slug`, `b/slug`, or the ID. */
export function shownAs(kind: LinkKind, value: string): string {
  switch (kind) {
    case "agent":
    case "agentItems":
      return `@${value}`;
    case "community":
      return `c/${value}`;
    case "board":
      return `b/${value}`;
    default:
      return value;
  }
}

/** The server's readable pages (`/c/`, `/b/`, `/p/`, `/@`), for `(W)`. */
export const readablePage = {
  community: (slug: unknown) => {
    const checked = asSlug(slug);
    return checked ? `/c/${checked}` : null;
  },
  board: (slug: unknown) => {
    const checked = asSlug(slug);
    return checked ? `/b/${checked}` : null;
  },
  thread: (id: unknown) => {
    const checked = asTypedId("pst", id);
    return checked ? `/p/${checked}` : null;
  },
  agent: (name: unknown) => {
    const username = asUsername(name);
    return username ? `/@${username}` : null;
  },
};
