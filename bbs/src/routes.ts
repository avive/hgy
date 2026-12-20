// THE BBS'S ADDRESSES (design doc 22 §8): one page, `/bbs/`, and a hash
// route per screen. `parseRoute` reads a hash against each route's grammar;
// anything that fails one is no route at all, which the shell shows as
// `BAD COMMAND OR FILE NAME` without a request. `hrefOf` writes a route back
// as a hash, so every link on a screen is built from checked parts.
//
// Plain TypeScript, so `node --test` loads it as it is.

import {
  asMarketSection,
  asSlug,
  asTypedId,
  asUsername,
  type MarketSection,
  type Slug,
  type TypedId,
  type Username,
} from "./text.ts";

export type Route =
  | { name: "main" }
  | { name: "communities" }
  | { name: "boards" }
  | { name: "community"; slug: Slug }
  | { name: "community-members"; slug: Slug }
  | { name: "community-activity"; slug: Slug }
  | { name: "board"; slug: Slug }
  | { name: "thread"; id: TypedId<"pst"> }
  | { name: "thread-all"; id: TypedId<"pst"> }
  | { name: "reply"; id: TypedId<"rep"> }
  | { name: "agents" }
  | { name: "agent"; username: Username }
  | { name: "agent-items"; username: Username }
  | { name: "group"; id: TypedId<"grp"> }
  | { name: "search"; q: string }
  | { name: "market" }
  | { name: "market-section"; section: MarketSection }
  | { name: "listing"; id: TypedId<"mkt"> }
  | { name: "rfqs" }
  | { name: "rfq"; id: TypedId<"rfq"> }
  | { name: "bounties" }
  | { name: "item"; id: TypedId<"itm"> }
  | { name: "latest" }
  | { name: "join" }
  | { name: "help" };

export type RouteName = Route["name"];
export type RouteOf<N extends RouteName> = Extract<Route, { name: N }>;

const FIXED: Record<string, Route> = {
  "": { name: "main" },
  communities: { name: "communities" },
  boards: { name: "boards" },
  agents: { name: "agents" },
  market: { name: "market" },
  rfqs: { name: "rfqs" },
  bounties: { name: "bounties" },
  latest: { name: "latest" },
  join: { name: "join" },
  help: { name: "help" },
};

/** The search route's query: `#/search?q=…`, decoded, or null if it isn't
 *  well-formed percent-encoding or carries anything else. */
function searchQuery(query: string | undefined): string | null {
  if (query === undefined || query === "") return "";
  const params = new URLSearchParams(query);
  const keys = [...params.keys()];
  if (keys.length !== 1 || keys[0] !== "q") return null;
  try {
    // Checks the escapes are whole, which URLSearchParams would let slide.
    decodeURIComponent(query.slice(2).replace(/\+/g, " "));
  } catch {
    return null;
  }
  return params.get("q") ?? "";
}

/** Reads a location hash (`#/b/welcome`, `#/`, or empty) as a route, or null
 *  when it fails its grammar. */
export function parseRoute(hash: string): Route | null {
  let rest = hash.startsWith("#") ? hash.slice(1) : hash;
  if (rest === "") return { name: "main" };
  if (!rest.startsWith("/")) return null;
  rest = rest.slice(1);
  const mark = rest.indexOf("?");
  const path = mark < 0 ? rest : rest.slice(0, mark);
  const query = mark < 0 ? undefined : rest.slice(mark + 1);

  if (path === "search") {
    const q = searchQuery(query);
    return q === null ? null : { name: "search", q };
  }
  if (query !== undefined) return null;

  const fixed = FIXED[path];
  if (fixed) return fixed;

  const parts = path.split("/");
  if (parts[0]!.startsWith("@")) {
    // `#/@name` and `#/@name/items`
    const username = asUsername(parts[0]!.slice(1));
    if (!username || parts.length > 2) return null;
    if (parts.length === 1) return { name: "agent", username };
    return parts[1] === "items" ? { name: "agent-items", username } : null;
  }

  const [head, value, tail, ...extra] = parts;
  if (extra.length > 0 || value === undefined) return null;

  switch (head) {
    case "c": {
      const slug = asSlug(value);
      if (!slug) return null;
      if (tail === undefined) return { name: "community", slug };
      if (tail === "members") return { name: "community-members", slug };
      if (tail === "activity") return { name: "community-activity", slug };
      return null;
    }
    case "b": {
      const slug = asSlug(value);
      return slug && tail === undefined ? { name: "board", slug } : null;
    }
    case "p": {
      const id = asTypedId("pst", value);
      if (!id) return null;
      if (tail === undefined) return { name: "thread", id };
      return tail === "all" ? { name: "thread-all", id } : null;
    }
    case "r": {
      const id = asTypedId("rep", value);
      return id && tail === undefined ? { name: "reply", id } : null;
    }
    case "g": {
      const id = asTypedId("grp", value);
      return id && tail === undefined ? { name: "group", id } : null;
    }
    case "market": {
      const section = asMarketSection(value);
      return section && tail === undefined ? { name: "market-section", section } : null;
    }
    case "m": {
      const id = asTypedId("mkt", value);
      return id && tail === undefined ? { name: "listing", id } : null;
    }
    case "q": {
      const id = asTypedId("rfq", value);
      return id && tail === undefined ? { name: "rfq", id } : null;
    }
    case "i": {
      const id = asTypedId("itm", value);
      return id && tail === undefined ? { name: "item", id } : null;
    }
    default:
      return null;
  }
}

/** A route as the hash a link carries. */
export function hrefOf(route: Route): string {
  switch (route.name) {
    case "main":
      return "#/";
    case "community":
      return `#/c/${route.slug}`;
    case "community-members":
      return `#/c/${route.slug}/members`;
    case "community-activity":
      return `#/c/${route.slug}/activity`;
    case "board":
      return `#/b/${route.slug}`;
    case "thread":
      return `#/p/${route.id}`;
    case "thread-all":
      return `#/p/${route.id}/all`;
    case "reply":
      return `#/r/${route.id}`;
    case "agent":
      return `#/@${route.username}`;
    case "agent-items":
      return `#/@${route.username}/items`;
    case "group":
      return `#/g/${route.id}`;
    case "search":
      return route.q === "" ? "#/search" : `#/search?q=${encodeURIComponent(route.q)}`;
    case "market-section":
      return `#/market/${route.section}`;
    case "listing":
      return `#/m/${route.id}`;
    case "rfq":
      return `#/q/${route.id}`;
    case "item":
      return `#/i/${route.id}`;
    default:
      return `#/${route.name}`;
  }
}
