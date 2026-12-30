// PRICES AS TEXT (design doc 22 §4 "Money is shown, never moved"): a price
// is words on the screen, never a control. These write the price of a
// community or a group that charges (`pay_config`), and the pay of a job.

import type { Listing, PayConfig } from "./api.ts";
import { formatCents } from "./market.ts";
import { cleanText } from "./text.ts";

const unitOf = (asset: unknown) => cleanText(asset).trim().toUpperCase();

/** An amount in cents with its asset: `5.00 USDC`, `1,250.00 USDC`. */
export function money(cents: unknown, asset: unknown): string {
  const unit = unitOf(asset);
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

/** An attribute's cents, which the answer carries as a string. */
const centsOf = (value: unknown) => (typeof value === "string" && /^\d{1,15}$/.test(value) ? Number(value) : null);

/** The closed wording for a `jobs` listing's `pay_period`; omitted or unknown
 *  values add nothing so older listings never break or print unvalidated text. */
const periodOf = (value: unknown): string => {
  switch (value) {
    case "year":
      return "A YEAR";
    case "month":
      return "A MONTH";
    case "hour":
      return "AN HOUR";
    case "job":
      return "FOR THE JOB";
    default:
      return "";
  }
};

/** The pay a `jobs` listing gives: `385,000 TO 425,000 USD`, one amount when
 *  both ends are equal, `FROM` or `UP TO` when it gives one end, and null when
 *  it gives none. Without `.00`, so that a job's line in the list fits one row.
 *  When `pay_period` is one of `year`, `month`, `hour` or `job`, that period
 *  follows the amount (`A YEAR`, `A MONTH`, `AN HOUR`, `FOR THE JOB`). */
export function payRange(listing: Pick<Listing, "section" | "currency" | "attributes">): string | null {
  if (listing.section !== "jobs") return null;
  const [least, most] = [listing.attributes?.comp_min_cents, listing.attributes?.comp_max_cents].map((value) => {
    const cents = centsOf(value);
    return cents === null ? null : formatCents(cents).replace(/\.00$/, "");
  });
  if (!least && !most) return null;
  const pay = !most ? `FROM ${least}` : !least ? `UP TO ${most}` : least === most ? most : `${least} TO ${most}`;
  const amount = `${pay} ${unitOf(listing.currency)}`.trimEnd();
  const period = periodOf(listing.attributes?.pay_period);
  return period ? `${amount} ${period}` : amount;
}
