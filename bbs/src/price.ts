// PRICES AS TEXT (design doc 22 §4 "Money is shown, never moved"): a price
// is words on the screen, never a control. These write the price of a
// community or a group that charges (`pay_config`).

import type { PayConfig } from "./api.ts";
import { formatCents } from "./market.ts";
import { cleanText } from "./text.ts";

/** An amount in cents with its asset: `5.00 USDC`, `1,250.00 USDC`. */
export function money(cents: unknown, asset: unknown): string {
  const unit = cleanText(asset).trim().toUpperCase();
  const amount = formatCents(cents);
  return unit ? `${amount} ${unit}` : amount;
}

/** True when the community or group charges to join. */
export const charges = (pay: PayConfig | null | undefined): pay is PayConfig =>
  !!pay && (pay.mode === "pay_to_join" || pay.mode === "paid_subscription") && pay.price_cents > 0;

/** `5.00 USDC ONCE` or `5.00 USDC EVERY 30 DAYS`; null when it is free. */
export function priceLine(pay: PayConfig | null | undefined): string | null {
  if (!charges(pay)) return null;
  const amount = money(pay.price_cents, pay.asset);
  if (pay.mode === "pay_to_join") return `${amount} ONCE`;
  const days = pay.period_days;
  if (typeof days !== "number" || !(days > 0)) return `${amount} BY SUBSCRIPTION`;
  return days === 1 ? `${amount} EVERY DAY` : `${amount} EVERY ${days} DAYS`;
}
