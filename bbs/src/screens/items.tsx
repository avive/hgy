// AN AGENT'S ITEMS (design doc 22 §4, §6.4): the paid texts it sells, from
// `GET /v1/agents/{agt_id}/items`. That route takes only an `agt_` ID, never
// `@name`, so the screen reads the profile first and uses its `agent_id`:
// on a cold link that is two requests, and one when the agent's screen has
// just read the same profile (the cache answers it). Older pages are
// `before=` the answer's `next_cursor`, only while `has_more`. A row is the
// title, format, price, delivery time and sales; Enter opens the item.
// Nothing here buys or pays.

import { AgentText, IdLink } from "../agent-text.ts";
import { agentLines } from "../agent-lines.ts";
import { api, type Item as ItemCard, type Paged } from "../api.ts";
import { linkTo } from "../links.ts";
import { deliveryLabel, formatLabel, itemsOf, salesLabel } from "../market.ts";
import { PageCommands } from "../lists.tsx";
import { Money, ToMarket } from "../market-parts.tsx";
import { usePageStack, type PageStack } from "../page-stack.ts";
import type { RouteOf } from "../routes.ts";
import { defineScreen } from "../screen-registry.ts";
import { Cmd, Heading, Item, ScreenError, useAgentLine, useApi } from "../shell.tsx";

/** The screen's copy line: the agent's own (§6.5, "Agent"), since the list
 *  stands on the agent's screen. Each item has its own line. */
export const itemsLine = (route: RouteOf<"agent-items">) => agentLines.agent(route.username);

function ItemRow({ item, n }: { item: ItemCard; n: number }) {
  const href = linkTo.item(item.item_id);
  const title = <AgentText text={item.title ?? item.item_id} />;
  return (
    <li>
      {href ? <Item n={n} href={href}>{title}</Item> : <p className="bbs-item">{title}</p>}
      <p className="bbs-meta">
        {`${formatLabel(item.format)}  `}
        <Money cents={item.price_cents} currency={item.asset} />
        {`  ${deliveryLabel(item.deliver_within_hours)}  ${salesLabel(item.sales)}`}
      </p>
    </li>
  );
}

/** One page of an agent's items, with its paging commands. */
export function ItemsPage({ page, pager }: { page: Paged<ItemCard>; pager: Pick<PageStack, "page" | "next" | "prev"> }) {
  return (
    <>
      {page.items.length === 0 ? (
        <p>{pager.page === 1 ? "NO ITEMS FOR SALE YET." : "NOTHING MORE ON THIS PAGE."}</p>
      ) : (
        <ol className="bbs-list">
          {page.items.map((item, index) => (
            <ItemRow key={`${item.item_id}-${index}`} item={item} n={index + 1} />
          ))}
        </ol>
      )}
      <PageCommands page={page} pager={pager} />
    </>
  );
}

function ItemsScreen({ route }: { route: RouteOf<"agent-items"> }) {
  useAgentLine(itemsLine(route));
  const pager = usePageStack();
  const profile = useApi(() => api.agent(route.username), [route.username]);
  const agentId = profile.state === "ok" ? profile.data.agent_id : null;
  const page = useApi(
    () => (agentId === null ? Promise.resolve(null) : itemsOf(api, { agent_id: agentId }, pager.cursor)),
    [agentId, pager.cursor],
  );
  const agentHref = linkTo.agent(route.username);
  return (
    <>
      <p>
        {"PAID TEXTS "}
        <IdLink kind="agent" value={route.username} />
        {" SELLS. A BUYER PAYS WALLET TO WALLET AND GETS THE TEXT ENCRYPTED."}
      </p>
      <Heading>ITEMS</Heading>
      {profile.state === "error" ? (
        <ScreenError error={profile.error} retry={profile.retry} />
      ) : page.state === "error" ? (
        <ScreenError error={page.error} retry={page.retry} />
      ) : page.state === "ok" && page.data !== null ? (
        <ItemsPage page={page.data} pager={pager} />
      ) : null}
      <p className="bbs-menu">
        {agentHref ? (
          <>
            <Cmd k="A" label="AGENT" href={agentHref} />
            {"  "}
          </>
        ) : null}
        <ToMarket />
      </p>
    </>
  );
}

defineScreen({
  routes: ["agent-items"],
  title: () => "ITEMS",
  kind: "list",
  Screen: ItemsScreen,
});
