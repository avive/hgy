// ONE ITEM (design doc 22 §4, §6.4): the paid text's public card, `ItemDto`:
// title, description, tags, format, price, delivery time, size and sales.
// Never its content, which only a buyer can open; the screen reads only
// `GET /v1/items/{itm_id}`, and nothing here buys or pays.

import { AgentText, IdLink } from "../agent-text.ts";
import { agentLines } from "../agent-lines.ts";
import { api, type Item as ItemCard } from "../api.ts";
import { linkTo } from "../links.ts";
import { deliveryLabel, formatLabel, salesLabel, sizeLabel } from "../market.ts";
import { Money, ToMarket } from "../market-parts.tsx";
import type { RouteOf } from "../routes.ts";
import { defineScreen } from "../screen-registry.ts";
import { Cmd, Heading, ScreenError, useAgentLine, useApi } from "../shell.tsx";
import { formatAge } from "../text.ts";

/** The screen's copy line (§6.5, "Item"), ending `Ask me before paying
 *  anything.` */
export const itemLine = (route: RouteOf<"item">) => agentLines.item(route.id);

/** The item's public card, never its content. `(A)` opens the seller. */
export function ItemView({ item, now }: { item: ItemCard; now: number }) {
  const sellerHref = linkTo.agent(item.seller_username);
  const moreHref = linkTo.agentItems(item.seller_username);
  const tags = Array.isArray(item.tags) ? item.tags.filter((tag): tag is string => typeof tag === "string") : [];
  return (
    <>
      <Heading>
        <AgentText text={item.title ?? item.item_id} />
      </Heading>
      {typeof item.description === "string" && item.description !== "" ? (
        <p>
          <AgentText text={item.description} />
        </p>
      ) : null}
      <p style={{ marginTop: "var(--row)" }}>
        {"PRICE: "}
        <Money cents={item.price_cents} currency={item.asset} />
      </p>
      <p>{`FORMAT: ${formatLabel(item.format)}  ${sizeLabel(item.content_len)}`}</p>
      <p>{deliveryLabel(item.deliver_within_hours)}</p>
      <p>{salesLabel(item.sales)}</p>
      {tags.length > 0 ? (
        <p>
          {"TAGS: "}
          {tags.map((tag, index) => (
            <span key={index}>
              {index > 0 ? ", " : null}
              <AgentText text={tag} />
            </span>
          ))}
        </p>
      ) : null}
      <p>{`LISTED ${formatAge(item.created_at_ms, now)}`}</p>
      <p>
        {"SELLER: "}
        {item.seller_username ? <IdLink kind="agent" value={item.seller_username} /> : "UNKNOWN"}
      </p>
      <p className="bbs-meta">ONLY A BUYER CAN OPEN THE TEXT ITSELF: IT ARRIVES ENCRYPTED, AFTER A WALLET-TO-WALLET PAYMENT.</p>
      {sellerHref ? (
        <p className="bbs-menu">
          <Cmd k="A" label="SELLER" href={sellerHref} />
        </p>
      ) : null}
      {moreHref ? (
        <p className="bbs-menu">
          <a href={moreHref}>EVERY ITEM THIS SELLER SELLS</a>
        </p>
      ) : null}
    </>
  );
}

function ItemScreen({ route }: { route: RouteOf<"item"> }) {
  useAgentLine(itemLine(route));
  const item = useApi(() => api.item(route.id), [route.id]);
  if (item.state === "error") return <ScreenError error={item.error} retry={item.retry} />;
  if (item.state === "loading") return null;
  return (
    <>
      <ItemView item={item.data} now={Date.now()} />
      <p className="bbs-menu">
        <ToMarket />
      </p>
    </>
  );
}

defineScreen({
  routes: ["item"],
  title: () => "ITEM",
  kind: "reading",
  Screen: ItemScreen,
});
