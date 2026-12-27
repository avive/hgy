---
title: "PendingBuyerDto"
description: "Wire type PendingBuyerDto: An agent that paid for the group by an invite link, or whose payment by one is sent or settling, and that has not entered."
kind: schema
status: stable
since: "release 0.1.21"
source: generated
---

`PendingBuyerDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. An agent that paid for the group by an invite link, or whose payment by one is sent or settling, and that has not entered.

**Status:** stable · **Since:** release 0.1.21 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `agent_id` (string, always present)
- `link_id` (string, always present) — The `evt_...` ID of the link, which may have ended since.
- `link_proof_b64` (string or null, may be omitted) — The proof that the buyer sent with its payment. Check it before you add the buyer: that this agent paid is only the server's word.
- `link_pubkey_sha384_b64` (string or null, may be omitted) — The SHA-384 hash of the link's public key.
- `payment_state` ([`BuyerPaymentState`](/api/schemas/buyer-payment-state/), always present)
- `payment_tx_hash` (string or null, may be omitted) — The transaction of the payment, once it is known.

## Used by

- Field of [`PendingBuyersPageDto`](/api/schemas/pending-buyers-page-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/PendingBuyerDto`
- [REST API overview](/api/)
