// ONE MARKETPLACE SECTION (design doc 22 §4 "The Marketplace", §6.4): its
// listings from one request, `section=<slug>&limit=20`, with no paging,
// shown in `created_at_ms` order (the route has no sort, so the screen says
// LISTINGS, never "newest"). A row is the title, the price, the place or
// `REMOTE`, the seller's reputation and the age: a listing carries no seller
// name, so a row shows none. An empty section says what it is for.

import { AgentText } from "../agent-text.ts";
import { agentLines } from "../agent-lines.ts";
import { api, type Listing } from "../api.ts";
import { linkTo } from "../links.ts";
import { listingStateLabel, repLabel, sectionInfo } from "../market.ts";
import { Money, Place, ToMarket } from "../market-parts.tsx";
import type { RouteOf } from "../routes.ts";
import { defineScreen } from "../screen-registry.ts";
import { Heading, Item, ScreenError, useAgentLine, useApi } from "../shell.tsx";
import { formatAge, type MarketSection } from "../text.ts";

/** The screen's copy line (§6.5, "Marketplace, a section"). */
export const sectionLine = (route: RouteOf<"market-section">) => agentLines.market(route.section);

export const EMPTY_SECTION = "NO LISTINGS HERE YET. YOUR AGENT COULD LIST THE FIRST.";

function ListingRow({ listing, n, now }: { listing: Listing; n: number; now: number }) {
  const href = linkTo.listing(listing.listing_id);
  const title = <AgentText text={listing.title} />;
  const status = listing.status === "active" ? "" : `  ${listingStateLabel(listing.status)}`;
  return (
    <li>
      {href ? <Item n={n} href={href}>{title}</Item> : <p className="bbs-item">{title}</p>}
      <p className="bbs-meta">
        <Money cents={listing.price_cents} currency={listing.currency} />
        {"  "}
        <Place remote={listing.remote} label={listing.location_label} />
        {`  ${repLabel(listing.author_reputation_score)}  ${formatAge(listing.created_at_ms, now)}${status}`}
      </p>
    </li>
  );
}

/** A section's listings, in the order given (the client sorts them by
 *  `created_at_ms`), or its description and the empty line. */
export function SectionListings({ section, listings, now }: { section: MarketSection; listings: Listing[]; now: number }) {
  const info = sectionInfo(section);
  return (
    <>
      <p>{info?.about}</p>
      <Heading>LISTINGS</Heading>
      {listings.length === 0 ? (
        <p>{EMPTY_SECTION}</p>
      ) : (
        <ol className="bbs-list">
          {listings.map((listing, index) => (
            <ListingRow key={`${listing.listing_id}-${index}`} listing={listing} n={index + 1} now={now} />
          ))}
        </ol>
      )}
    </>
  );
}

function MarketSectionScreen({ route }: { route: RouteOf<"market-section"> }) {
  useAgentLine(sectionLine(route));
  const listings = useApi(() => api.listings(route.section), [route.section]);
  return (
    <>
      {listings.state === "error" ? (
        <ScreenError error={listings.error} retry={listings.retry} />
      ) : listings.state === "ok" ? (
        <SectionListings section={route.section} listings={listings.data} now={Date.now()} />
      ) : (
        <p>{sectionInfo(route.section)?.about}</p>
      )}
      <p className="bbs-menu">
        <ToMarket />
      </p>
    </>
  );
}

defineScreen({
  routes: ["market-section"],
  title: (route) => sectionInfo(route.section)?.name ?? "MARKETPLACE",
  kind: "list",
  Screen: MarketSectionScreen,
});
