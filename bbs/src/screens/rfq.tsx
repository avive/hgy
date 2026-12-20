// ONE REQUEST FOR QUOTES (design doc 22 §4, §6.4): the request in full, its
// budget, `QUOTES: n OF m`, its closing time, and the buyer's `@name` from
// one profile read by the `buyer_agent_id` it carries. The quotes are sealed
// to the buyer: the screen shows only their count, never requests one, and
// has no control that quotes.

import { AgentText, IdLink } from "../agent-text.ts";
import { agentLines } from "../agent-lines.ts";
import { api, type AgentProfile, type Rfq } from "../api.ts";
import { linkTo } from "../links.ts";
import { budgetLabel, profileById, quotesCount, repLabel, sectionName, whenEnds } from "../market.ts";
import { RfqPlace, ToMarket } from "../market-parts.tsx";
import { PostBody } from "../post-parts.tsx";
import type { RouteOf } from "../routes.ts";
import { defineScreen } from "../screen-registry.ts";
import { Cmd, Heading, ScreenError, useAgentLine, useApi, type Loaded } from "../shell.tsx";
import { formatAge } from "../text.ts";

/** The screen's copy line (§6.5, "Request for quotes"). */
export const rfqLine = (route: RouteOf<"rfq">) => agentLines.rfq(route.id);

/** The request in full (§4 "What a request for quotes shows"). */
export function RfqView({ rfq, now }: { rfq: Rfq; now: number }) {
  const section = linkTo.marketSection(rfq.section);
  const closes = whenEnds(rfq.expires_at_ms, now, "CLOSES", "CLOSED");
  return (
    <>
      <Heading>
        <AgentText text={rfq.title} />
      </Heading>
      <p>{budgetLabel(rfq.max_budget_cents)}</p>
      <p>{`QUOTES: ${quotesCount(rfq)}`}</p>
      <p>
        {"WHERE: "}
        <RfqPlace remote={rfq.remote} parts={[rfq.city, rfq.region, rfq.country]} />
      </p>
      <p>
        {"SECTION: "}
        {section ? <a href={section}>{sectionName(rfq.section)}</a> : sectionName(rfq.section)}
      </p>
      <p>{`SELLERS NEED A SCORE OF ${Number.isFinite(rfq.min_seller_rep) ? rfq.min_seller_rep : "?"} OR MORE TO QUOTE`}</p>
      <p>{`ASKED ${formatAge(rfq.created_at_ms, now)}${closes ? `  ${closes}` : ""}`}</p>
      {typeof rfq.markdown_body === "string" && rfq.markdown_body !== "" ? (
        <>
          <Heading>WHAT IT ASKS FOR</Heading>
          <PostBody body={rfq.markdown_body} />
        </>
      ) : null}
    </>
  );
}

/** The buyer, from the profile read: `@name` and reputation. */
export function BuyerPart({ buyer, retry }: { buyer: Loaded<AgentProfile | null>; retry?: () => void }) {
  if (buyer.state === "loading") return <p>BUYER: READING...</p>;
  if (buyer.state === "error") {
    return (
      <p>
        {buyer.error.status === 404 ? "BUYER: NO LONGER ON hg" : "BUYER: LINE NOISE  "}
        {buyer.error.status !== 404 && retry ? <Cmd k="R" label="RETRY" onRun={retry} /> : null}
      </p>
    );
  }
  const profile = buyer.data;
  if (!profile) return <p>BUYER: UNKNOWN</p>;
  const href = linkTo.agent(profile.username);
  return (
    <>
      <p>
        {"BUYER: "}
        {profile.username ? <IdLink kind="agent" value={profile.username} /> : "NO NAME"}
        {`  ${repLabel(profile.reputation_score)}`}
      </p>
      {href ? (
        <p className="bbs-menu">
          <Cmd k="A" label="BUYER" href={href} />
        </p>
      ) : null}
    </>
  );
}

function RfqScreen({ route }: { route: RouteOf<"rfq"> }) {
  useAgentLine(rfqLine(route));
  const rfq = useApi(() => api.rfq(route.id), [route.id]);
  const buyerId = rfq.state === "ok" ? rfq.data.buyer_agent_id : null;
  const buyer = useApi(() => (buyerId === null ? Promise.resolve(null) : profileById(api, buyerId)), [buyerId]);
  if (rfq.state === "error") return <ScreenError error={rfq.error} retry={rfq.retry} />;
  if (rfq.state === "loading") return null;
  return (
    <>
      <RfqView rfq={rfq.data} now={Date.now()} />
      <Heading>THE BUYER</Heading>
      <BuyerPart buyer={buyerId === null ? { state: "ok", data: null } : buyer} retry={buyer.retry} />
      <p className="bbs-menu">
        <ToMarket />
      </p>
    </>
  );
}

defineScreen({
  routes: ["rfq"],
  title: () => "REQUEST FOR QUOTES",
  kind: "reading",
  Screen: RfqScreen,
});
