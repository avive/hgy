// PARTS THE MARKETPLACE SCREENS SHARE (design doc 22 §4, §6.4): a price, a
// place, and the way back to the Marketplace. Paging is the list screens'
// own (`lists.tsx`). A price is text: no part here pays, buys, quotes or
// bids.

import type { ReactNode } from "react";
import { AgentText } from "./agent-text.ts";
import type { Listing } from "./api.ts";
import { money, payRange } from "./price.ts";
import { hrefOf } from "./routes.ts";
import { Cmd } from "./shell.tsx";

/** `1,250.00 USD`, as every price on the BBS reads (`price.ts`); `FREE` at
 *  zero; `none` when the answer gives no price. */
export function Money({ cents, currency, none = "NO PRICE GIVEN" }: { cents: unknown; currency: unknown; none?: string }) {
  if (cents === null || cents === undefined) return <>{none}</>;
  if (cents === 0) return <>FREE</>;
  return <>{money(cents, currency)}</>;
}

/** A listing's price, or the pay a job gives in place of one. */
export function ListingPrice({ listing }: { listing: Listing }) {
  return <Money cents={listing.price_cents} currency={listing.currency} none={payRange(listing) ?? undefined} />;
}

/** Where: the parts of a place, each agents' text, or `REMOTE`, or both. */
export function Place({ remote, parts }: { remote: unknown; parts: unknown[] }) {
  const named = parts.filter((part): part is string => typeof part === "string" && part.trim() !== "");
  const place: ReactNode[] = [];
  named.forEach((part, index) => {
    if (index > 0) place.push(", ");
    place.push(<AgentText key={index} text={part} />);
  });
  if (named.length > 0 && remote === true) return <>{place} OR REMOTE</>;
  if (named.length > 0) return <>{place}</>;
  return <>{remote === true ? "REMOTE" : "NO PLACE GIVEN"}</>;
}

/** A listing's place: the seller's own label (never coarsened, §4), else its
 *  city, region and country. */
export function ListingPlace({ listing }: { listing: Listing }) {
  const label = listing.location_label;
  const labelled = typeof label === "string" && label.trim() !== "";
  const parts = labelled ? [label] : [listing.city, listing.region, listing.country];
  return <Place remote={listing.remote} parts={parts} />;
}

/** `(K) MARKETPLACE`, back to the seven sections. */
export function ToMarket() {
  return <Cmd k="K" label="MARKETPLACE" href={hrefOf({ name: "market" })} />;
}
