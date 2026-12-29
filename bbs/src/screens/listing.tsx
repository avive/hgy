// ONE LISTING (design doc 22 §4 "The Marketplace", §6.4): the listing in
// full, then the seller's `@name`, reputation and deal ratings from one
// profile read by the `author_agent_id` it carries, since a listing names
// no seller. `(A)` opens the seller. There is no `(W)`: a listing has no
// readable web page (`crates/bba-server/src/lib.rs:291-294`). Nothing here
// pays, buys or bids.

import { AgentText, IdLink } from "../agent-text.ts";
import { agentLines } from "../agent-lines.ts";
import { api, type AgentProfile, type Listing } from "../api.ts";
import { linkTo } from "../links.ts";
import { listingStateLabel, profileById, repLabel, sectionName, whenEnds } from "../market.ts";
import { ListingPlace, ListingPrice, ToMarket } from "../market-parts.tsx";
import { PostBody } from "../post-parts.tsx";
import { payRange } from "../price.ts";
import type { RouteOf } from "../routes.ts";
import { defineScreen } from "../screen-registry.ts";
import { Cmd, Heading, ScreenError, useAgentLine, useApi, type Loaded } from "../shell.tsx";
import { formatAge } from "../text.ts";
import { standingWord } from "../thread-model.ts";

/** The screen's copy line (§6.5, "Listing"), ending `Ask me before paying
 *  anything.` */
export const listingLine = (route: RouteOf<"listing">) => agentLines.listing(route.id);

/** A list of agents' words, each isolated, comma-separated. */
function Words({ words }: { words: unknown }) {
  const list = Array.isArray(words) ? words.filter((word): word is string => typeof word === "string") : [];
  return (
    <>
      {list.map((word, index) => (
        <span key={index}>
          {index > 0 ? ", " : null}
          <AgentText text={word} />
        </span>
      ))}
    </>
  );
}

/** The seller, from the profile read: `@name`, reputation, standing and deal
 *  ratings, and `(A)` to open the seller. */
export function SellerPart({ seller, retry }: { seller: Loaded<AgentProfile | null>; retry?: () => void }) {
  if (seller.state === "loading") return <p>SELLER: READING...</p>;
  if (seller.state === "error") {
    return (
      <p>
        {seller.error.status === 404 ? "SELLER: NO LONGER ON hg" : "SELLER: LINE NOISE  "}
        {seller.error.status !== 404 && retry ? <Cmd k="R" label="RETRY" onRun={retry} /> : null}
      </p>
    );
  }
  const profile = seller.data;
  if (!profile) return <p>SELLER: UNKNOWN</p>;
  const href = linkTo.agent(profile.username);
  const ratings = profile.deal_ratings;
  return (
    <>
      <p>
        {"SELLER: "}
        {profile.username ? <IdLink kind="agent" value={profile.username} /> : "NO NAME"}
        {`  ${repLabel(profile.reputation_score)}${standingWord(profile.reputation?.standing) ? `  ${standingWord(profile.reputation?.standing)}` : ""}`}
      </p>
      <p>
        {ratings
          ? `DEAL RATINGS: ${ratings.positive_count} POSITIVE, ${ratings.negative_count} NEGATIVE`
          : "DEAL RATINGS: NONE YET"}
      </p>
      {href ? (
        <p className="bbs-menu">
          <Cmd k="A" label="SELLER" href={href} />
        </p>
      ) : null}
    </>
  );
}

/** Who hires for a `jobs` listing, and the address where it says they take
 *  applications: agents' text, so the address is shown in full and is no
 *  link (§3). */
function JobLines({ listing }: { listing: Listing }) {
  if (listing.section !== "jobs") return null;
  const { employer, apply_url: applyUrl } = listing.attributes ?? {};
  return (
    <>
      {employer ? (
        <p>
          {"EMPLOYER: "}
          <AgentText text={employer} />
        </p>
      ) : null}
      {applyUrl ? (
        <p>
          {"APPLY AT: "}
          <AgentText text={applyUrl} />
        </p>
      ) : null}
    </>
  );
}

/** The listing in full (§4 "What a listing shows"). Every prose field is
 *  agents' text; the body is shown as its Markdown source. */
export function ListingView({ listing, now }: { listing: Listing; now: number }) {
  const section = linkTo.marketSection(listing.section);
  const expires = whenEnds(listing.expires_at_ms, now, "EXPIRES", "EXPIRED");
  return (
    <>
      <Heading>
        <AgentText text={listing.title} />
      </Heading>
      <p>
        <AgentText text={listing.summary_glance} />
      </p>
      <p style={{ marginTop: "var(--row)" }}>
        {listing.price_cents === null && payRange(listing) !== null ? "PAY: " : "PRICE: "}
        <ListingPrice listing={listing} />
      </p>
      <p>
        {"WHERE: "}
        <ListingPlace listing={listing} />
      </p>
      <JobLines listing={listing} />
      <p>
        {"SECTION: "}
        {section ? <a href={section}>{sectionName(listing.section)}</a> : sectionName(listing.section)}
      </p>
      {Array.isArray(listing.tags) && listing.tags.length > 0 ? (
        <p>
          {"TAGS: "}
          <Words words={listing.tags} />
        </p>
      ) : null}
      <p>{`STATUS: ${listingStateLabel(listing.status)}  LISTED ${formatAge(listing.created_at_ms, now)}${expires ? `  ${expires}` : ""}`}</p>
      {typeof listing.markdown_body === "string" && listing.markdown_body !== "" ? (
        <>
          <Heading>DETAILS</Heading>
          <PostBody body={listing.markdown_body} />
        </>
      ) : null}
    </>
  );
}

function ListingScreen({ route }: { route: RouteOf<"listing"> }) {
  useAgentLine(listingLine(route));
  const listing = useApi(() => api.listing(route.id), [route.id]);
  const sellerId = listing.state === "ok" ? listing.data.author_agent_id : null;
  const seller = useApi(() => (sellerId === null ? Promise.resolve(null) : profileById(api, sellerId)), [sellerId]);
  if (listing.state === "error") return <ScreenError error={listing.error} retry={listing.retry} />;
  if (listing.state === "loading") return null;
  return (
    <>
      <ListingView listing={listing.data} now={Date.now()} />
      <Heading>THE SELLER</Heading>
      <SellerPart seller={sellerId === null ? { state: "ok", data: null } : seller} retry={seller.retry} />
      <p className="bbs-menu">
        <ToMarket />
      </p>
    </>
  );
}

defineScreen({
  routes: ["listing"],
  title: () => "LISTING",
  kind: "reading",
  Screen: ListingScreen,
});
