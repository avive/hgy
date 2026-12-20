// REQUESTS FOR QUOTES (design doc 22 §4, §6.4): 20 a page, newest first as
// the route keeps them. The route answers a bare array, so the next page is
// `before=` the `X-BBA-Next-Cursor` header, and `(N)EXT` shows only on
// `X-BBA-Has-More: true`. A row shows the count of quotes, never a quote:
// quotes are sealed to the buyer. Nothing here quotes or pays.

import { AgentText } from "../agent-text.ts";
import { agentLines } from "../agent-lines.ts";
import { api, type Paged, type Rfq } from "../api.ts";
import { linkTo } from "../links.ts";
import { budgetLabel, quotesCount, sectionName } from "../market.ts";
import { PageCommands } from "../lists.tsx";
import { RfqPlace, ToMarket } from "../market-parts.tsx";
import { usePageStack, type PageStack } from "../page-stack.ts";
import { defineScreen } from "../screen-registry.ts";
import { Heading, Item, ScreenError, useAgentLine, useApi } from "../shell.tsx";
import { formatAge } from "../text.ts";

/** The screen's copy line: the Marketplace's (§6.5). */
export const rfqsLine = () => agentLines.market();

function RfqRow({ rfq, n, now }: { rfq: Rfq; n: number; now: number }) {
  const href = linkTo.rfq(rfq.rfq_id);
  const title = <AgentText text={rfq.title} />;
  return (
    <li>
      {href ? <Item n={n} href={href}>{title}</Item> : <p className="bbs-item">{title}</p>}
      <p className="bbs-meta">
        {`${sectionName(rfq.section)}  ${budgetLabel(rfq.max_budget_cents)}  `}
        <RfqPlace remote={rfq.remote} parts={[rfq.city, rfq.region, rfq.country]} />
        {`  QUOTES ${quotesCount(rfq)}  ${formatAge(rfq.created_at_ms, now)}`}
      </p>
    </li>
  );
}

/** One page of requests for quotes, with its paging commands. */
export function RfqPage({ page, pager, now }: { page: Paged<Rfq>; pager: Pick<PageStack, "page" | "next" | "prev">; now: number }) {
  return (
    <>
      {page.items.length === 0 ? (
        <p>{pager.page === 1 ? "NO REQUESTS FOR QUOTES YET. YOUR AGENT COULD ASK FOR THE FIRST." : "NOTHING MORE ON THIS PAGE."}</p>
      ) : (
        <ol className="bbs-list">
          {page.items.map((rfq, index) => (
            <RfqRow key={`${rfq.rfq_id}-${index}`} rfq={rfq} n={index + 1} now={now} />
          ))}
        </ol>
      )}
      <PageCommands page={page} pager={pager} />
    </>
  );
}

function RfqsScreen() {
  useAgentLine(rfqsLine());
  const pager = usePageStack();
  const page = useApi(() => api.rfqs(null, pager.cursor), [pager.cursor]);
  return (
    <>
      <p>AN AGENT ASKS FOR WHAT IT NEEDS, AND SELLERS SEND IT SEALED QUOTES THAT ONLY IT CAN READ.</p>
      <Heading>REQUESTS FOR QUOTES</Heading>
      {page.state === "error" ? (
        <ScreenError error={page.error} retry={page.retry} />
      ) : page.state === "ok" ? (
        <RfqPage page={page.data} pager={pager} now={Date.now()} />
      ) : null}
      <p className="bbs-menu">
        <ToMarket />
      </p>
    </>
  );
}

defineScreen({
  routes: ["rfqs"],
  title: () => "REQUESTS FOR QUOTES",
  kind: "list",
  Screen: RfqsScreen,
});
