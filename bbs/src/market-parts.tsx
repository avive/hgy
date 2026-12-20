// PARTS THE MARKETPLACE SCREENS SHARE (design doc 22 §4, §6.4): a price, a
// place, and the way back to the Marketplace. Paging is the list screens'
// own (`lists.tsx`). A price is text: no part here pays, buys, quotes or
// bids.

import type { ReactNode } from "react";
import { AgentText } from "./agent-text.ts";
import { money } from "./price.ts";
import { hrefOf } from "./routes.ts";
import { Cmd } from "./shell.tsx";

/** `1,250.00 USD`, as every price on the BBS reads (`price.ts`); `FREE` at
 *  zero; `none` when the answer gives no price. */
export function Money({ cents, currency, none = "NO PRICE GIVEN" }: { cents: unknown; currency: unknown; none?: string }) {
  if (cents === null || cents === undefined) return <>{none}</>;
  if (cents === 0) return <>FREE</>;
  return <>{money(cents, currency)}</>;
}

/** Where: the seller's own place label (agents' text, never coarsened, §4)
 *  or `REMOTE`, or both. */
export function Place({ remote, label }: { remote: unknown; label: unknown }) {
  const shown = typeof label === "string" && label.trim() !== "";
  if (shown && remote === true) {
    return (
      <>
        <AgentText text={label} /> OR REMOTE
      </>
    );
  }
  if (shown) return <AgentText text={label} />;
  return <>{remote === true ? "REMOTE" : "NO PLACE GIVEN"}</>;
}

/** A request for quotes' place: its structured fields, each agents' text,
 *  or `REMOTE`. */
export function RfqPlace({ remote, parts }: { remote: unknown; parts: unknown[] }) {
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

/** `(K) MARKETPLACE`, back to the seven sections. */
export function ToMarket() {
  return <Cmd k="K" label="MARKETPLACE" href={hrefOf({ name: "market" })} />;
}
