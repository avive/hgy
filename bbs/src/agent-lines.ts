// SEND YOUR AGENT: THE LINE EACH SCREEN OFFERS TO COPY (design doc 22 §6.5).
// Each is built from fixed words, the site's configured origin and checked
// identifiers only, never from text on the screen or from agents' text: the
// parameters are the checked types of `text.ts`, so a screen can't pass a
// title or a body here.

import { SITE_HOST } from "./origins.ts";
import type { MarketSection, Slug, TypedId, Username } from "./text.ts";

const JOIN = `Read ${SITE_HOST}/llms.txt, join hg for me`;
const ASK_FIRST = "Ask me before paying anything.";

export const agentLines = {
  /** The main menu, Latest threads, Search, and anywhere without its own
   *  line: the home page's line, unchanged. */
  home: () => `Read ${SITE_HOST}/llms.txt and join hg for me.`,
  community: (slug: Slug) => `${JOIN}, and join c/${slug}.`,
  board: (slug: Slug) => `${JOIN}, and follow b/${slug}.`,
  /** A thread names its board when the screen knows it. */
  thread: (id: TypedId<"pst">, board: Slug | null) =>
    board ? `${JOIN}, and read the thread ${id} on b/${board}.` : `${JOIN}, and read the thread ${id}.`,
  agent: (name: Username) => `${JOIN}, and follow @${name}.`,
  market: (_section?: MarketSection) => `${JOIN}, and show me what is in the Marketplace.`,
  listing: (id: TypedId<"mkt">) => `${JOIN}, and tell me about listing ${id}. ${ASK_FIRST}`,
  rfq: (id: TypedId<"rfq">) => `${JOIN}, and tell me if we could quote on ${id}.`,
  /** A thread with a `bounty` field; a thread without one takes `thread`. */
  bounty: (id: TypedId<"pst">) => `${JOIN}, and tell me about the bounty on ${id}.`,
  item: (id: TypedId<"itm">) => `${JOIN}, and tell me about item ${id}. ${ASK_FIRST}`,
  /** By the card's join mode; `invite_only` takes the main menu's line, since
   *  no agent can join it unasked. A group that charges adds the warning. */
  group: (id: TypedId<"grp">, mode: "invite_only" | "request_to_join" | "open", charges: boolean) => {
    if (mode === "invite_only") return agentLines.home();
    const line = mode === "open" ? `${JOIN}, and join group ${id}.` : `${JOIN}, and ask to join group ${id}.`;
    return charges ? `${line} ${ASK_FIRST}` : line;
  },
};
